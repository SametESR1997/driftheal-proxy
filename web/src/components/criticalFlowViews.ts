import { createElement } from 'react'
import { formatNumber, translate } from '../i18n.ts'

export interface BatchReplayResult {
  dryRun: boolean
  acceptedCount?: number
  eligibleCount?: number
  skippedCount: number
}

export interface BatchReplayController {
  canPreview(selectedCount: number, busy: boolean): boolean
  canQueue(selectedCount: number, busy: boolean, preview: string | null): boolean
  preview(selectedIds: string[]): Promise<{ message: string; error: boolean }>
  queue(selectedIds: string[]): Promise<{ message: string; clearSelection: boolean; error: boolean }>
}

export function createBatchReplayController(
  onReplayBatch: (eventIds: string[], dryRun: boolean) => Promise<BatchReplayResult>,
): BatchReplayController {
  let inFlight = false
  return {
    canPreview: (selectedCount, busy) => selectedCount > 0 && !busy && !inFlight,
    canQueue: (selectedCount, busy, preview) => selectedCount > 0 && !busy && !inFlight && Boolean(preview),
    async preview(selectedIds) {
      if (selectedIds.length === 0 || inFlight) {
        return { message: '', error: false }
      }
      inFlight = true
      try {
        const result = await onReplayBatch(selectedIds, true)
        return {
          message: translate('ui.batch_preview_eligible_skipped', {
            eligible: formatNumber(result.eligibleCount ?? 0),
            skipped: formatNumber(result.skippedCount),
          }),
          error: false,
        }
      } catch {
        return { message: translate('ui.replay_failed'), error: true }
      } finally {
        inFlight = false
      }
    },
    async queue(selectedIds) {
      if (selectedIds.length === 0 || inFlight) {
        return { message: '', clearSelection: false, error: false }
      }
      inFlight = true
      try {
        const result = await onReplayBatch(selectedIds, false)
        return {
          message: translate('ui.batch_preview_queued_skipped', {
            queued: formatNumber(result.acceptedCount ?? 0),
            skipped: formatNumber(result.skippedCount),
          }),
          clearSelection: true,
          error: false,
        }
      } catch {
        return { message: translate('ui.replay_failed'), clearSelection: false, error: true }
      } finally {
        inFlight = false
      }
    },
  }
}

export function BatchReplayControlsView({
  selectedCount,
  batchBusy,
  batchPreview,
  batchError = false,
  onPreview,
  onQueue,
}: {
  selectedCount: number
  batchBusy: boolean
  batchPreview: string | null
  batchError?: boolean
  onPreview: () => void
  onQueue: () => void
}) {
  return createElement(
    'div',
    { className: 'row', style: { marginTop: 12 } },
    createElement(
      'button',
      { type: 'button', className: 'secondary', disabled: !selectedCount || batchBusy, onClick: onPreview },
      `${translate('ui.preview_batch')}${selectedCount}${translate('ui.right_parenthesis')}`,
    ),
    createElement(
      'button',
      { type: 'button', disabled: !selectedCount || batchBusy || !batchPreview || batchError, onClick: onQueue },
      translate('ui.queue_eligible_events'),
    ),
    batchPreview
      ? createElement(
          'span',
          {
            className: batchError ? 'muted error' : 'muted',
            role: batchError ? 'alert' : undefined,
            'aria-live': 'polite',
          },
          batchPreview,
        )
      : null,
  )
}

export interface EraseCredentials {
  currentPassword: string
  mfaCode: string
}

export function createAccountErasureController(
  onErase: (input: EraseCredentials) => Promise<void>,
) {
  let inFlight = false
  return {
    canConfirm(input: EraseCredentials, pending: boolean): boolean {
      return !pending && !inFlight && Boolean(input.currentPassword) && Boolean(input.mfaCode.trim())
    },
    async submit(input: EraseCredentials): Promise<{ ok: boolean; error: boolean; ignored?: boolean }> {
      if (inFlight || !input.currentPassword || !input.mfaCode.trim()) {
        return { ok: false, error: false, ignored: true }
      }
      inFlight = true
      try {
        await onErase({ currentPassword: input.currentPassword, mfaCode: input.mfaCode.trim() })
        return { ok: true, error: false }
      } catch {
        return { ok: false, error: true }
      } finally {
        inFlight = false
      }
    },
  }
}

export function AccountErasurePanelView({
  confirmErase,
  currentPassword,
  mfaCode,
  pending,
  error,
  passwordId,
  mfaId,
  onOpenConfirm,
  onCancel,
  onPasswordChange,
  onMfaChange,
  onSubmit,
}: {
  confirmErase: boolean
  currentPassword: string
  mfaCode: string
  pending: boolean
  error: boolean
  passwordId: string
  mfaId: string
  onOpenConfirm: () => void
  onCancel: () => void
  onPasswordChange: (value: string) => void
  onMfaChange: (value: string) => void
  onSubmit: () => void
}) {
  if (!confirmErase) {
    return createElement(
      'button',
      { type: 'button', className: 'danger', onClick: onOpenConfirm },
      translate('ui.erase_account_and_data'),
    )
  }
  return createElement(
    'div',
    { className: 'settings-password-row' },
    createElement(
      'div',
      { className: 'field' },
      createElement('label', { htmlFor: passwordId }, translate('ui.current_password_to_confirm')),
      createElement('input', {
        id: passwordId,
        type: 'password',
        autoComplete: 'current-password',
        value: currentPassword,
        disabled: pending,
        onChange: (event: { target: { value: string } }) => onPasswordChange(event.target.value),
      }),
    ),
    createElement(
      'div',
      { className: 'field' },
      createElement('label', { htmlFor: mfaId }, translate('ui.authenticator_or_recovery_code')),
      createElement('input', {
        id: mfaId,
        value: mfaCode,
        autoComplete: 'one-time-code',
        disabled: pending,
        onChange: (event: { target: { value: string } }) => onMfaChange(event.target.value),
      }),
    ),
    error
      ? createElement('div', { className: 'notice error', role: 'alert' }, translate('ui.sensitive_action_failed'))
      : null,
    createElement(
      'div',
      { className: 'row' },
      createElement(
        'button',
        {
          type: 'button',
          className: 'danger',
          disabled: pending || !currentPassword || !mfaCode.trim(),
          onClick: onSubmit,
        },
        translate(pending ? 'ui.please_wait' : 'ui.confirm_erasure_irreversible'),
      ),
      createElement(
        'button',
        { type: 'button', className: 'secondary', disabled: pending, onClick: onCancel },
        translate('ui.cancel'),
      ),
    ),
  )
}
