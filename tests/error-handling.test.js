const request = require('supertest');
const express = require('express');
const { createApp } = require('../src/app');
const errorHandler = require('../src/middleware/errorHandler');

const app = createApp();

describe('safe error responses (S1-3)', () => {
  it('answers malformed JSON with a generic 400', async () => {
    const res = await request(app)
      .post('/api/auth/register')
      .set('Content-Type', 'application/json')
      .send('{bad');
    expect(res.status).toBe(400);
    expect(res.body.error).toEqual({ message: 'Invalid request body', code: 'INVALID_BODY' });
  });

  it('answers an oversized body with 413', async () => {
    const res = await request(app)
      .post('/api/auth/register')
      .send({ name: 'x'.repeat(200000) });
    expect(res.status).toBe(413);
    expect(res.body.error.code).toBe('BODY_TOO_LARGE');
  });

  it('hides internal error text on a 500', async () => {
    const broken = express();
    broken.get('/boom', () => {
      throw new Error('Operation users.findOne() buffering timed out');
    });
    broken.use(errorHandler);
    const res = await request(broken).get('/boom');
    expect(res.status).toBe(500);
    expect(res.body.error.message).toBe('Something went wrong. Please try again.');
  });

  it('reports the database as unavailable on /health', async () => {
    const down = createApp();
    down.locals.isDatabaseReady = () => false;
    const res = await request(down).get('/health');
    expect(res.status).toBe(503);
    expect(res.body.status).toBe('unavailable');
  });
});
