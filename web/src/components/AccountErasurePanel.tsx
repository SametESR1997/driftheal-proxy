import { useId, useState } from 'react'
import { AccountErasurePanelView, type EraseCredentials } from './criticalFlowViews.ts'

export type { EraseCredentials }

export function AccountErasurePanel({
  onErase,
}: {
  onErase: (input: EraseCredentials) => Promise<void>
}) {
  const [confirmErase, setConfirmErase] = useState(false)
  const [currentPassword, setCurrentPassword] = useState('')
  const [mfaCode, setMfaCode] = useState('')
  const [pending, setPending] = useState(false)
  const [error, setError] = useState(false)
  const passwordId = useId()
  const mfaId = useId()

  const erase = async () => {
    if (pending || !currentPassword || !mfaCode.trim()) return
    setPending(true)
    setError(false)
    try {
      await onErase({ currentPassword, mfaCode: mfaCode.trim() })
    } catch {
      setError(true)
    } finally {
      setPending(false)
    }
  }

  return (
    <AccountErasurePanelView
      confirmErase={confirmErase}
      currentPassword={currentPassword}
      mfaCode={mfaCode}
      pending={pending}
      error={error}
      passwordId={passwordId}
      mfaId={mfaId}
      onOpenConfirm={() => {
        setError(false)
        setConfirmErase(true)
      }}
      onCancel={() => {
        setError(false)
        setCurrentPassword('')
        setMfaCode('')
        setConfirmErase(false)
      }}
      onPasswordChange={setCurrentPassword}
      onMfaChange={setMfaCode}
      onSubmit={() => void erase()}
    />
  )
}
