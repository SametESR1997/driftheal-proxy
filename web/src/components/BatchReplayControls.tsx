import { useState } from 'react'
import { formatNumber, translate } from '../i18n.ts'
import { BatchReplayControlsView, type BatchReplayResult } from './criticalFlowViews.ts'

export type { BatchReplayResult }

export function BatchReplayControls({
  selectedIds,
  batchPreview,
  onBatchPreviewChange,
  onClearSelection,
  onReplayBatch,
}: {
  selectedIds: string[]
  batchPreview: string | null
  onBatchPreviewChange: (value: string | null) => void
  onClearSelection: () => void
  onReplayBatch: (eventIds: string[], dryRun: boolean) => Promise<BatchReplayResult>
}) {
  const [batchBusy, setBatchBusy] = useState(false)
  const [batchError, setBatchError] = useState(false)

  const previewBatch = async () => {
    if (batchBusy || selectedIds.length === 0) return
    setBatchBusy(true)
    setBatchError(false)
    try {
      const result = await onReplayBatch(selectedIds, true)
      onBatchPreviewChange(translate('ui.batch_preview_eligible_skipped', {
        eligible: formatNumber(result.eligibleCount ?? 0),
        skipped: formatNumber(result.skippedCount),
      }))
    } catch {
      setBatchError(true)
      onBatchPreviewChange(translate('ui.replay_failed'))
    } finally {
      setBatchBusy(false)
    }
  }

  const queueBatch = async () => {
    if (batchBusy || selectedIds.length === 0 || !batchPreview || batchError) return
    setBatchBusy(true)
    setBatchError(false)
    try {
      const result = await onReplayBatch(selectedIds, false)
      onBatchPreviewChange(translate('ui.batch_preview_queued_skipped', {
        queued: formatNumber(result.acceptedCount ?? 0),
        skipped: formatNumber(result.skippedCount),
      }))
      onClearSelection()
    } catch {
      setBatchError(true)
      onBatchPreviewChange(translate('ui.replay_failed'))
    } finally {
      setBatchBusy(false)
    }
  }

  return (
    <BatchReplayControlsView
      selectedCount={selectedIds.length}
      batchBusy={batchBusy}
      batchPreview={batchPreview}
      batchError={batchError}
      onPreview={() => void previewBatch()}
      onQueue={() => void queueBatch()}
    />
  )
}
