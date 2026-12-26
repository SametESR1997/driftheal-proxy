import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { validateMaskPathsInput } from '../../web/src/maskPaths.ts'

describe('dashboard mask path input validation', () => {
  it('accepts JSON Pointer paths and wildcards', () => {
    assert.equal(validateMaskPathsInput(['/customer/nationalId', '/users/*/code']), null)
  })

  it('rejects empty, malformed, oversized, and excessive paths', () => {
    assert.equal(validateMaskPathsInput(['']), 'invalid_mask_path')
    assert.equal(validateMaskPathsInput(['customer/id']), 'invalid_mask_path')
    assert.equal(validateMaskPathsInput([`/${'a'.repeat(200)}`]), 'invalid_mask_path')
    assert.equal(
      validateMaskPathsInput(Array.from({ length: 51 }, (_, i) => `/field${i}`)),
      'too_many_mask_paths',
    )
  })
})
