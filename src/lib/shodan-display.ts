/** Drawing helper for the Shodan layer. It runs in the browser, so it must not
 *  import the server side of Shodan, which reads files. */
import type { ShodanHost } from './shodan';

/**
 * Where to draw a host: a stable offset of at most about 150 m, so hosts that
 * share a centroid fan out instead of stacking. The record keeps its own place.
 */
export function displayPosition(row: Pick<ShodanHost, 'stableId' | 'lat' | 'lon'>): { lat: number; lon: number } {
  let hash = 2166136261;
  for (const char of row.stableId) {
    hash ^= char.charCodeAt(0);
    hash = Math.imul(hash, 16777619) >>> 0;
  }
  const angle = ((hash % 360) * Math.PI) / 180;
  const radiusM = 40 + ((hash >>> 9) % 110);
  const dLat = (radiusM * Math.cos(angle)) / 111_320;
  const dLon = (radiusM * Math.sin(angle)) / (111_320 * Math.max(0.2, Math.cos((row.lat * Math.PI) / 180)));
  return { lat: row.lat + dLat, lon: row.lon + dLon };
}
