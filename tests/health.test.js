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
