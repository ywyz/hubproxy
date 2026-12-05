import { apiRequest, getJSON } from '@/api'

export interface PackageRef {
  id: string
  name: string
}

export interface SavedVersion extends PackageRef {
  version: string
  count: number
  revision: string
}

export interface Installer {
  key: string
  url: string
  sha256: string
  architecture: string
  locale: string
  scope: string
  type: string
  selected: boolean
  effective: boolean
  eligible: boolean
}

export interface PackageDetails extends Omit<SavedVersion, 'count'> {
  versions: string[]
  installers: Installer[]
}

const base = '/api/admin/winget'

export function searchPackages(q: string, signal: AbortSignal) {
  return getJSON<{ packages: PackageRef[] }>(`${base}/search?${new URLSearchParams({ q })}`, { signal })
}

export function getPackage(id: string, version: string, signal: AbortSignal) {
  const params = new URLSearchParams({ id })
  if (version) params.set('version', version)
  return getJSON<PackageDetails>(`${base}/package?${params}`, { signal })
}

export function getSelections(signal: AbortSignal) {
  return getJSON<{ packages: SavedVersion[] }>(`${base}/selections`, { signal })
}

export function savePackage({ id, version, revision }: PackageDetails, keys: string[]) {
  return getJSON<PackageDetails>(`${base}/package`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ id, version, revision, keys }),
  })
}

export async function revokePackage({ id, version, revision }: SavedVersion) {
  const params = new URLSearchParams({ id, version, revision })
  await apiRequest(`${base}/package?${params}`, { method: 'DELETE' })
}
