const MAX_MASK_PATHS = 50
const MAX_MASK_PATH_LENGTH = 200
const MASK_PATH_RE = /^\/(?:[A-Za-z0-9_.-]+|\*)(?:\/(?:[A-Za-z0-9_.-]+|\*))*$/

export type MaskPathsValidationError = 'too_many_mask_paths' | 'invalid_mask_path'

export function validateMaskPathsInput(paths: string[]): MaskPathsValidationError | null {
  if (paths.length > MAX_MASK_PATHS) return 'too_many_mask_paths'
  for (const path of paths) {
    const trimmed = path.trim()
    if (!trimmed || trimmed.length > MAX_MASK_PATH_LENGTH || !MASK_PATH_RE.test(trimmed)) {
      return 'invalid_mask_path'
    }
  }
  return null
}
