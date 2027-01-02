import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import {
  AccountErasurePanelView,
  BatchReplayControlsView,
  createAccountErasureController,
  createBatchReplayController,
} from '../../web/src/components/criticalFlowViews.ts'

describe('critical web flows: batch replay and account erasure', () => {
  it('renders BatchReplayControlsView disabled/enabled/error states safely', () => {
    const emptyHtml = renderToStaticMarkup(createElement(BatchReplayControlsView, {
      selectedCount: 0,
      batchBusy: false,
      batchPreview: null,
      onPreview: () => {},
      onQueue: () => {},
    }))
    assert.equal((emptyHtml.match(/disabled=""/g) ?? []).length, 2)

    const previewHtml = renderToStaticMarkup(createElement(BatchReplayControlsView, {
      selectedCount: 2,
      batchBusy: false,
      batchPreview: 'Eligible: 2 · Skipped: 0',
      onPreview: () => {},
      onQueue: () => {},
    }))
    assert.equal((previewHtml.match(/disabled=""/g) ?? []).length, 0)
    assert.ok(previewHtml.includes('Eligible: 2'))

    const errorHtml = renderToStaticMarkup(createElement(BatchReplayControlsView, {
      selectedCount: 2,
      batchBusy: false,
      batchPreview: 'Replay failed',
      batchError: true,
      onPreview: () => {},
      onQueue: () => {},
    }))
    assert.ok(errorHtml.includes('role="alert"'))
    assert.equal((errorHtml.match(/disabled=""/g) ?? []).length, 1)
  })

  it('guards batch replay preview/queue against double submission and handles errors', async () => {
    const calls: Array<{ ids: string[]; dryRun: boolean }> = []
    let releasePreview!: () => void
    const controller = createBatchReplayController(async (ids, dryRun) => {
      calls.push({ ids, dryRun })
      if (dryRun) {
        await new Promise<void>((resolve) => { releasePreview = resolve })
        return { dryRun: true, eligibleCount: 2, skippedCount: 1 }
      }
      if (ids[0] === 'fail') throw new Error('network_error')
      return { dryRun: false, acceptedCount: 1, skippedCount: 0 }
    })

    const p1 = controller.preview(['e1', 'e2'])
    // Second call while in-flight is ignored.
    const p2 = controller.preview(['e1', 'e2'])
    assert.equal(controller.canPreview(2, false), false)
    releasePreview()
    const [r1, r2] = await Promise.all([p1, p2])
    assert.equal(r1.error, false)
    assert.equal(r2.message, '')
    assert.equal(calls.length, 1)

    const failed = await controller.queue(['fail'])
    assert.equal(failed.error, true)
    assert.equal(failed.clearSelection, false)

    const ok = await controller.queue(['e1'])
    assert.equal(ok.error, false)
    assert.equal(ok.clearSelection, true)
  })

  it('renders AccountErasurePanelView confirm, disabled, pending, and error states', () => {
    const collapsed = renderToStaticMarkup(createElement(AccountErasurePanelView, {
      confirmErase: false,
      currentPassword: '',
      mfaCode: '',
      pending: false,
      error: false,
      passwordId: 'pw',
      mfaId: 'mfa',
      onOpenConfirm: () => {},
      onCancel: () => {},
      onPasswordChange: () => {},
      onMfaChange: () => {},
      onSubmit: () => {},
    }))
    assert.ok(collapsed.includes('danger'))
    assert.ok(!collapsed.includes('type="password"'))

    const missingCreds = renderToStaticMarkup(createElement(AccountErasurePanelView, {
      confirmErase: true,
      currentPassword: 'pw',
      mfaCode: '  ',
      pending: false,
      error: true,
      passwordId: 'pw',
      mfaId: 'mfa',
      onOpenConfirm: () => {},
      onCancel: () => {},
      onPasswordChange: () => {},
      onMfaChange: () => {},
      onSubmit: () => {},
    }))
    assert.ok(missingCreds.includes('role="alert"'))
    assert.equal((missingCreds.match(/disabled=""/g) ?? []).length, 1)

    const pending = renderToStaticMarkup(createElement(AccountErasurePanelView, {
      confirmErase: true,
      currentPassword: 'pw',
      mfaCode: '123456',
      pending: true,
      error: false,
      passwordId: 'pw',
      mfaId: 'mfa',
      onOpenConfirm: () => {},
      onCancel: () => {},
      onPasswordChange: () => {},
      onMfaChange: () => {},
      onSubmit: () => {},
    }))
    // Both inputs and both buttons must be disabled during submission.
    assert.equal((pending.match(/disabled=""/g) ?? []).length, 4)
  })

  it('guards account erasure controller against empty credentials, double submit, and API errors', async () => {
    let calls = 0
    let rejectErase!: (err: Error) => void
    const controller = createAccountErasureController(async () => {
      calls += 1
      if (calls === 1) {
        await new Promise<void>((_, reject) => { rejectErase = reject })
      }
    })

    const empty = await controller.submit({ currentPassword: '', mfaCode: '123456' })
    assert.equal(empty.ignored, true)
    assert.equal(calls, 0)

    const first = controller.submit({ currentPassword: 'secret', mfaCode: ' 123456 ' })
    const dup = await controller.submit({ currentPassword: 'secret', mfaCode: '123456' })
    assert.equal(dup.ignored, true)
    assert.equal(calls, 1)
    rejectErase(new Error('invalid_mfa_code'))
    const firstResult = await first
    assert.deepEqual(firstResult, { ok: false, error: true })

    const second = await controller.submit({ currentPassword: 'secret', mfaCode: '654321' })
    assert.deepEqual(second, { ok: true, error: false })
    assert.equal(calls, 2)
  })
})
