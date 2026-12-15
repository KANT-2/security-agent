import '@testing-library/jest-dom/vitest'
import { cleanup } from '@testing-library/react'
import { afterEach } from 'vitest'
// The screen's words, loaded as the app loads them.
import '../i18n/i18n'

// Vitest globals are off, so Testing Library cannot register its own cleanup.
afterEach(cleanup)
// Each test starts as a first visit. Tests in the node environment have no storage.
afterEach(() => globalThis.localStorage?.clear())
