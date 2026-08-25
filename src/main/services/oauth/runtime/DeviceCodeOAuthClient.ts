import { net } from 'electron'
import * as z from 'zod'

import { OAuthServiceError } from '../errors'
import { OAuthHttpError, type OAuthTokenResponse, OAuthTokenResponseSchema } from './PkceOAuthClient'

const TOKEN_HTTP_TIMEOUT_MS = 30_000
const DEVICE_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:device_code'
const DEFAULT_DEVICE_POLL_INTERVAL_SECS = 5
const DEVICE_SLOW_DOWN_INCREMENT_MS = 5_000
const MIN_DEVICE_CODE_EXPIRY_SECS = 10 * 60

const httpsUri = z.string().refine((value) => {
  if ([...value].some((char) => char.charCodeAt(0) < 32)) return false
  try {
    return new URL(value).protocol === 'https:'
  } catch {
    return false
  }
}, 'verification URI must be https')

const DeviceAuthorizationResponseSchema = z.object({
  device_code: z.string().min(1),
  user_code: z.string().regex(/^[A-Za-z0-9-]+$/),
  verification_uri: httpsUri,
  verification_uri_complete: httpsUri.optional(),
  expires_in: z.number().positive(),
  interval: z.number().positive().optional()
})

export class DeviceFlowUnsupportedError extends Error {
  constructor(message = 'Device authorization grant is not supported') {
    super(message)
    this.name = 'DeviceFlowUnsupportedError'
  }
}

export interface DeviceAuthorization {
  deviceCode: string
  userCode: string
  verificationUri: string
  verificationUriComplete: string
  expiresIn: number
  interval: number
}

export interface DeviceCodeOAuthClientConfig {
  clientId: string
  deviceAuthorizationUrl: string
  tokenUrl: string
  scope: string
  extraDeviceParams?: Record<string, string>
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(abortError(signal))
      return
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    const onAbort = () => {
      clearTimeout(timer)
      reject(abortError(signal))
    }
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

function abortError(signal?: AbortSignal): Error {
  return signal?.reason instanceof Error ? signal.reason : new DOMException('This operation was aborted', 'AbortError')
}

function fetchSignal(signal?: AbortSignal): AbortSignal {
  const timeout = AbortSignal.timeout(TOKEN_HTTP_TIMEOUT_MS)
  return signal ? AbortSignal.any([signal, timeout]) : timeout
}

function tokenErrorCode(body: string): string | null {
  try {
    const parsed: unknown = JSON.parse(body)
    if (parsed && typeof parsed === 'object' && 'error' in parsed && typeof parsed.error === 'string') {
      return parsed.error
    }
  } catch {
    // Body is not JSON; callers surface the raw HTTP error.
  }
  return null
}

function completeVerificationUri(verificationUri: string, userCode: string, complete?: string): string {
  if (complete) return complete
  const separator = verificationUri.includes('?') ? '&' : '?'
  return `${verificationUri}${separator}user_code=${userCode}`
}

/**
 * RFC 8628 device-authorization client. Owns the device-code request and the
 * token-endpoint poll loop (pending / slow_down / denied / expired). Token
 * persistence and browser/UI stay with the caller.
 */
export class DeviceCodeOAuthClient {
  private pollState: { deviceCode: string; intervalMs: number; expiresAt: number } | null = null

  constructor(private readonly config: DeviceCodeOAuthClientConfig) {}

  async requestDeviceCode(signal?: AbortSignal): Promise<DeviceAuthorization> {
    const params = new URLSearchParams(this.config.extraDeviceParams)
    params.set('client_id', this.config.clientId)
    params.set('scope', this.config.scope)

    const response = await net.fetch(this.config.deviceAuthorizationUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: params.toString(),
      signal: fetchSignal(signal)
    })

    if (response.status === 404) {
      throw new DeviceFlowUnsupportedError()
    }
    if (!response.ok) {
      const body = await response.text().catch(() => '')
      throw new OAuthHttpError(`Failed to request device code: ${response.status}`, response.status, body)
    }

    const data = DeviceAuthorizationResponseSchema.parse(await response.json())
    const interval = Math.max(1, data.interval ?? DEFAULT_DEVICE_POLL_INTERVAL_SECS)
    const expiresIn = Math.max(data.expires_in, MIN_DEVICE_CODE_EXPIRY_SECS)
    const verificationUriComplete = completeVerificationUri(
      data.verification_uri,
      data.user_code,
      data.verification_uri_complete
    )

    this.pollState = {
      deviceCode: data.device_code,
      intervalMs: interval * 1000,
      expiresAt: Date.now() + expiresIn * 1000
    }

    return {
      deviceCode: data.device_code,
      userCode: data.user_code,
      verificationUri: data.verification_uri,
      verificationUriComplete,
      expiresIn,
      interval
    }
  }

  async pollToken(deviceCode: string, signal?: AbortSignal): Promise<OAuthTokenResponse> {
    const matching = this.pollState?.deviceCode === deviceCode ? this.pollState : null
    let intervalMs = matching?.intervalMs ?? DEFAULT_DEVICE_POLL_INTERVAL_SECS * 1000
    const deadline = matching?.expiresAt ?? Date.now() + MIN_DEVICE_CODE_EXPIRY_SECS * 1000

    // Sleep first: an immediate poll on a fresh code only returns
    // authorization_pending (and risks slow_down).
    while (true) {
      await sleep(intervalMs, signal)
      if (Date.now() > deadline) {
        throw new OAuthServiceError('Device code expired')
      }

      const response = await net.fetch(this.config.tokenUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: DEVICE_GRANT_TYPE,
          device_code: deviceCode,
          client_id: this.config.clientId
        }).toString(),
        signal: fetchSignal(signal)
      })

      if (response.ok) {
        return OAuthTokenResponseSchema.parse(await response.json())
      }

      const body = await response.text().catch(() => '')
      const errorCode = tokenErrorCode(body)
      switch (errorCode) {
        case 'authorization_pending':
          continue
        case 'slow_down':
          intervalMs += DEVICE_SLOW_DOWN_INCREMENT_MS
          if (matching) matching.intervalMs = intervalMs
          continue
        case 'access_denied':
          throw new OAuthServiceError('Authorization denied. The user rejected the request.')
        case 'expired_token':
          throw new OAuthServiceError('Device code expired')
        default:
          throw new OAuthHttpError(
            `Failed to exchange device code for token: ${response.status}`,
            response.status,
            body
          )
      }
    }
  }
}
