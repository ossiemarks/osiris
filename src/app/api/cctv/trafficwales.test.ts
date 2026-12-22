import { afterEach, describe, expect, it } from 'vitest';
import { clearSourceCache } from '@/lib/sourceCache';
import {
  DEFAULT_SOUTH_WALES_MAX_LAT,
  fetchTrafficWalesCameras,
  isTrafficWalesConfigured,
  isTrafficWalesImageUrl,
  mapTrafficWalesCamera,
  parseTrafficWalesCameras,
  relaySshArgs,
  tokenExpiryMs,
  trafficWalesConfig,
} from './trafficwales';

afterEach(() => clearSourceCache());

const location = (id: string, lat: number, uri: string, direction = 'eastBound') => ({
  id,
  predefinedLocationName: { values: [{ lang: 'cy', Value: 'Cymraeg' }, { lang: 'en', Value: `Camera ${id}` }] },
  location: { tpegPointLocation: { point: { pointCoordinates: { latitude: lat, longitude: -3.2 } }, tpegDirection: { Value: direction } } },
  _predefinedLocationExtension: { Any: [{ CCTVPredefinedLocationExtension: { cctvUri: uri, road: 'M4' } }] },
});
const inhibited = (id: string) => ({
  situationRecord: [{
    locationReference: { predefinedLocationReference: { id } },
    _situationRecordExtension: { Any: [{ inhibit: { '#text': 'true' } }] },
  }],
});

describe('Traffic Wales cameras', () => {
  it('keeps live South Wales cameras with an official still, and drops the rest', () => {
    const locations = { predefinedLocationReference: [
      location('CCTVCAM_M4_1', 51.6, 'https://cctv.traffic.wales/a.jpg'),
      location('CCTVCAM_OFF', 51.6, 'https://cctv.traffic.wales/b.jpg'),
      location('CCTVCAM_NORTH', 53.1, 'https://cctv.traffic.wales/c.jpg'),
      location('CCTVCAM_FOREIGN', 51.6, 'https://evil.example/d.jpg'),
      location('CCTVCAM_HTTP', 51.6, 'http://cctv.traffic.wales/e.jpg'),
    ] };
    const cameras = parseTrafficWalesCameras(locations, { situation: [inhibited('CCTVCAM_OFF')] });
    expect(cameras.map(c => c.id)).toEqual(['wales-m4_1']);
    expect(cameras[0]).toMatchObject({ name: 'Camera CCTVCAM_M4_1', road: 'M4', direction: 'eastBound' });
  });

  it('maps a camera to the map shape with its still as the feed', () => {
    const [camera] = parseTrafficWalesCameras(
      { predefinedLocationReference: [location('CCTVCAM_M4_1', 51.6, 'https://cctv.traffic.wales/a.jpg')] }, {});
    expect(mapTrafficWalesCamera(camera)).toEqual({
      id: 'wales-m4_1', lat: 51.6, lng: -3.2, name: 'Camera CCTVCAM_M4_1', city: 'M4, South Wales',
      country: 'United Kingdom', feed_url: 'https://cctv.traffic.wales/a.jpg', source: 'Traffic Wales',
    });
  });

  it('accepts only https stills on traffic.wales', () => {
    expect(isTrafficWalesImageUrl('https://traffic.wales/x.jpg')).toBe(true);
    expect(isTrafficWalesImageUrl('https://traffic.wales.evil.example/x.jpg')).toBe(false);
    expect(isTrafficWalesImageUrl('not a url')).toBe(false);
  });

  it('reads the configuration and the token expiry', () => {
    expect(trafficWalesConfig({}).maxLat).toBe(DEFAULT_SOUTH_WALES_MAX_LAT);
    expect(trafficWalesConfig({ CCTV_WALES_MAX_LAT: '51.8' }).maxLat).toBe(51.8);
    expect(isTrafficWalesConfigured({ TRAFFIC_WALES_USERNAME: 'u' })).toBe(false);
    expect(isTrafficWalesConfigured({ TRAFFIC_WALES_USERNAME: 'u', TRAFFIC_WALES_PASSWORD: 'p' })).toBe(true);
    const jwt = `h.${Buffer.from(JSON.stringify({ exp: 2000 })).toString('base64url')}.s`;
    expect(tokenExpiryMs(jwt)).toBe(2_000_000);
    expect(tokenExpiryMs('opaque', 5)).toBe(5 + 600_000);
  });

  it('builds a relay command that cannot read the host as an option', () => {
    expect(relaySshArgs({ relaySsh: 'me@relay.example', relaySshKey: '' }, 'api.example', 443).slice(-3))
      .toEqual(['-W', 'api.example:443', 'me@relay.example']);
    expect(() => relaySshArgs({ relaySsh: '-oProxyCommand=x', relaySshKey: '' }, 'api.example', 443)).toThrow();
  });

  it('loads nothing without credentials', async () => {
    const saved = [process.env.TRAFFIC_WALES_USERNAME, process.env.TRAFFIC_WALES_PASSWORD];
    delete process.env.TRAFFIC_WALES_USERNAME;
    delete process.env.TRAFFIC_WALES_PASSWORD;
    try {
      expect(await fetchTrafficWalesCameras()).toEqual([]);
    } finally {
      if (saved[0] !== undefined) process.env.TRAFFIC_WALES_USERNAME = saved[0];
      if (saved[1] !== undefined) process.env.TRAFFIC_WALES_PASSWORD = saved[1];
    }
  });
});

describe.skipIf(!process.env.RUN_LIVE_TESTS || !isTrafficWalesConfigured())('Traffic Wales live', () => {
  it('lists South Wales cameras from the real API', async () => {
    const cameras = await fetchTrafficWalesCameras();
    expect(cameras.length).toBeGreaterThan(0);
    expect(cameras.every(c => c.lat <= DEFAULT_SOUTH_WALES_MAX_LAT)).toBe(true);
  }, 90_000);
});
