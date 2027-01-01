const request = require('supertest');
const app = require('../src/app');
describe('GET /health', () => {
  it('returns ok', async () => {
    const res = await request(app).get('/health');
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('ok');
  });
});

describe('GET /assets/atrio-logo.png', () => {
  it('serves the email logo PNG with cache headers', async () => {
    const res = await request(app).get('/assets/atrio-logo.png');
    expect(res.status).toBe(200);
    expect(res.headers['content-type']).toMatch(/image\/png/);
    expect(res.headers['cache-control']).toContain('max-age=604800');
    expect(res.body.length).toBeGreaterThan(1000);
  });
});

describe('app hardening', () => {
  it('unknown route returns JSON 404', async () => {
    const res = await request(app).get('/api/does-not-exist');
    expect(res.status).toBe(404);
    expect(res.headers['content-type']).toMatch(/application\/json/);
    expect(res.body.error.code).toBe('NOT_FOUND');
  });
  it('unknown CORS origin is refused cleanly, not 500', async () => {
    const res = await request(app).get('/health').set('Origin', 'https://evil.example');
    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe('CORS_ORIGIN_DENIED');
    expect(res.headers['access-control-allow-origin']).toBeUndefined();
  });
  it('trust proxy is set for Railway single hop', () => {
    expect(app.get('trust proxy')).toBe(1);
  });
});
