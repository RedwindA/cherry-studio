import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const netMocks = vi.hoisted(() => ({
  fetch: vi.fn()
}))

vi.mock('electron', () => ({
  net: { fetch: netMocks.fetch }
}))

import { net } from 'electron'

import { OAuthServiceError } from '../../errors'
import { DeviceCodeOAuthClient, DeviceFlowUnsupportedError } from '../DeviceCodeOAuthClient'

const CONFIG = {
  clientId: 'client-1',
  deviceAuthorizationUrl: 'https://auth.example.com/device/code',
  tokenUrl: 'https://auth.example.com/token',
  scope: 'openid profile',
  extraDeviceParams: { referrer: 'grok-build' }
}

const DEVICE_BODY = {
  device_code: 'dev-1',
  user_code: 'ABCD-EFGH',
  verification_uri: 'https://auth.example.com/device',
  expires_in: 600,
  interval: 5
}

const okJson = (body: unknown, status = 200): Response =>
  ({ ok: true, status, statusText: 'OK', json: async () => body }) as Response

const errorJson = (status: number, body: unknown): Response =>
  ({
    ok: false,
    status,
    statusText: 'Error',
    json: async () => body,
    text: async () => JSON.stringify(body)
  }) as Response

function readBody(init: RequestInit | undefined): URLSearchParams {
  return new URLSearchParams(String(init?.body))
}

describe('DeviceCodeOAuthClient.requestDeviceCode', () => {
  beforeEach(() => vi.mocked(net.fetch).mockReset())

  it('posts client_id, scope, and extra params and returns a complete verification URI', async () => {
    vi.mocked(net.fetch).mockResolvedValue(okJson(DEVICE_BODY))

    const client = new DeviceCodeOAuthClient(CONFIG)
    const device = await client.requestDeviceCode()

    expect(device).toMatchObject({
      deviceCode: 'dev-1',
      userCode: 'ABCD-EFGH',
      verificationUri: 'https://auth.example.com/device',
      verificationUriComplete: 'https://auth.example.com/device?user_code=ABCD-EFGH',
      interval: 5
    })

    const [url, init] = vi.mocked(net.fetch).mock.calls[0]
    expect(String(url)).toBe('https://auth.example.com/device/code')
    expect(Object.fromEntries(readBody(init))).toEqual({
      client_id: 'client-1',
      scope: 'openid profile',
      referrer: 'grok-build'
    })
  })

  it('appends user_code with & when the verification URI already has a query', async () => {
    vi.mocked(net.fetch).mockResolvedValue(
      okJson({ ...DEVICE_BODY, verification_uri: 'https://auth.example.com/device?foo=1' })
    )

    const device = await new DeviceCodeOAuthClient(CONFIG).requestDeviceCode()
    expect(device.verificationUriComplete).toBe('https://auth.example.com/device?foo=1&user_code=ABCD-EFGH')
  })

  it('throws DeviceFlowUnsupportedError on 404', async () => {
    vi.mocked(net.fetch).mockResolvedValue({
      ok: false,
      status: 404,
      statusText: 'Not Found',
      text: async () => 'missing'
    } as Response)

    await expect(new DeviceCodeOAuthClient(CONFIG).requestDeviceCode()).rejects.toBeInstanceOf(
      DeviceFlowUnsupportedError
    )
  })

  it('rejects a user_code outside [A-Za-z0-9-]', async () => {
    vi.mocked(net.fetch).mockResolvedValue(okJson({ ...DEVICE_BODY, user_code: 'AB CD' }))
    await expect(new DeviceCodeOAuthClient(CONFIG).requestDeviceCode()).rejects.toThrow()
  })

  it('rejects a non-https verification URI', async () => {
    vi.mocked(net.fetch).mockResolvedValue(
      okJson({ ...DEVICE_BODY, verification_uri: 'http://auth.example.com/device' })
    )
    await expect(new DeviceCodeOAuthClient(CONFIG).requestDeviceCode()).rejects.toThrow()
  })

  it('throws OAuthHttpError on a non-404 failure', async () => {
    vi.mocked(net.fetch).mockResolvedValue(errorJson(500, { error: 'server_error' }))
    await expect(new DeviceCodeOAuthClient(CONFIG).requestDeviceCode()).rejects.toMatchObject({
      name: 'OAuthHttpError',
      status: 500
    })
  })
})

describe('DeviceCodeOAuthClient.pollToken', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    vi.mocked(net.fetch).mockReset()
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  async function startPoll(fetchQueue: Response[]): Promise<DeviceCodeOAuthClient> {
    const client = new DeviceCodeOAuthClient(CONFIG)
    vi.mocked(net.fetch).mockResolvedValueOnce(okJson(DEVICE_BODY))
    for (const response of fetchQueue) {
      vi.mocked(net.fetch).mockResolvedValueOnce(response)
    }
    await client.requestDeviceCode()
    return client
  }

  it('returns tokens after authorization_pending', async () => {
    const client = await startPoll([
      errorJson(400, { error: 'authorization_pending' }),
      okJson({ access_token: 'access', refresh_token: 'refresh' })
    ])

    const promise = client.pollToken('dev-1')
    await vi.advanceTimersByTimeAsync(5_000)
    await vi.advanceTimersByTimeAsync(5_000)
    await expect(promise).resolves.toEqual({ access_token: 'access', refresh_token: 'refresh' })

    const [, init] = vi.mocked(net.fetch).mock.calls[1]
    expect(Object.fromEntries(readBody(init))).toEqual({
      grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
      device_code: 'dev-1',
      client_id: 'client-1'
    })
  })

  it('increases the poll interval by 5s on slow_down', async () => {
    const client = await startPoll([errorJson(400, { error: 'slow_down' }), okJson({ access_token: 'access' })])

    const promise = client.pollToken('dev-1')
    await vi.advanceTimersByTimeAsync(5_000)
    expect(vi.mocked(net.fetch).mock.calls).toHaveLength(2)

    await vi.advanceTimersByTimeAsync(5_000)
    expect(vi.mocked(net.fetch).mock.calls).toHaveLength(2)

    await vi.advanceTimersByTimeAsync(5_000)
    await expect(promise).resolves.toEqual({ access_token: 'access' })
    expect(vi.mocked(net.fetch).mock.calls).toHaveLength(3)
  })

  it('throws when the user denies authorization', async () => {
    const client = await startPoll([errorJson(400, { error: 'access_denied' })])
    const promise = client.pollToken('dev-1')
    promise.catch(() => undefined)
    await vi.advanceTimersByTimeAsync(5_000)
    await expect(promise).rejects.toBeInstanceOf(OAuthServiceError)
    await expect(promise).rejects.toThrow(/denied/)
  })

  it('throws when the device code expires', async () => {
    const client = await startPoll([errorJson(400, { error: 'expired_token' })])
    const promise = client.pollToken('dev-1')
    promise.catch(() => undefined)
    await vi.advanceTimersByTimeAsync(5_000)
    await expect(promise).rejects.toThrow(/expired/)
  })

  it('aborts the poll when the signal is aborted', async () => {
    const client = await startPoll([])
    const controller = new AbortController()
    const promise = client.pollToken('dev-1', controller.signal)
    promise.catch(() => undefined)
    controller.abort()
    await expect(promise).rejects.toThrow()
    expect(vi.mocked(net.fetch).mock.calls).toHaveLength(1)
  })
})
