import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { useAuthStore } from '../auth'
import { getHealth } from '@/services/connect/config'

vi.mock('@/services/connect/config', () => ({
  postConfig: vi.fn().mockResolvedValue({ status: 'ok' }),
  getHealth: vi.fn(),
}))
vi.mock('@/services/audioEngine', () => ({ getAudioEngine: vi.fn(() => ({ stop: vi.fn() })) }))

/** What a guest deployment's /health answers once connect has signed in
 * with its API key (connect/core/guest.py). */
function guestHealth(overrides: Record<string, unknown> = {}) {
  return {
    ffmpeg: true,
    navidrome_configured: true,
    server_lock: null,
    session_server_type: 'jellyfin',
    session_server_software: '',
    guest_mode: true,
    guest_authenticated: true,
    default_output_device: { type: 'sonos', name: 'Wohnzimmer' },
    ...overrides,
  } as Awaited<ReturnType<typeof getHealth>>
}

describe('guest mode adoption', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    localStorage.clear()
    vi.clearAllMocks()
  })

  it('takes the session over when connect has a working guest login', async () => {
    const auth = useAuthStore()
    vi.mocked(getHealth).mockResolvedValue(guestHealth())

    await expect(auth.adoptGuest()).resolves.toBe(true)

    expect(auth.authenticated).toBe(true)
    expect(auth.serverType).toBe('jellyfin')
    // A session id of its own, so the queue and the device claims survive
    // a reload even though nothing ever signed in here.
    expect(auth.sessionId).not.toBe('')
    expect(auth.isGuest).toBe(true)
    expect(auth.health?.default_output_device).toEqual({ type: 'sonos', name: 'Wohnzimmer' })
  })

  it('stays out when guest mode has no working login', async () => {
    const auth = useAuthStore()
    vi.mocked(getHealth).mockResolvedValue(guestHealth({ guest_authenticated: false }))

    await expect(auth.adoptGuest()).resolves.toBe(false)

    expect(auth.authenticated).toBe(false)
    expect(auth.isGuest).toBe(false)
  })

  it('stays out on a deployment without guest mode', async () => {
    const auth = useAuthStore()
    vi.mocked(getHealth).mockResolvedValue(guestHealth({ guest_mode: false }))

    await expect(auth.adoptGuest()).resolves.toBe(false)

    expect(auth.authenticated).toBe(false)
  })

  it('stays out when health cannot be read at all', async () => {
    const auth = useAuthStore()
    vi.mocked(getHealth).mockRejectedValue(new Error('unreachable'))

    await expect(auth.adoptGuest()).resolves.toBe(false)

    expect(auth.authenticated).toBe(false)
  })

  it('treats a guest as no administrator', () => {
    const auth = useAuthStore()
    auth.serverType = 'jellyfin'
    auth.health = guestHealth()

    // The administration controls a guest must never see, hidden by the
    // same capability the server-side gate refuses anyway.
    expect(auth.capabilities.libraryScan).toBe(false)
    expect(auth.capabilities.logLevelControl).toBe(false)
    expect(auth.capabilities.castPermissions).toBe(false)
  })

  it('leaves a session with a real login its own capabilities', () => {
    const auth = useAuthStore()
    auth.serverType = 'jellyfin'
    auth.health = guestHealth({ guest_mode: false, guest_authenticated: false })

    expect(auth.isGuest).toBe(false)
    expect(auth.capabilities.libraryScan).toBe(true)
  })
})
