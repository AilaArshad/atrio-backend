function getHealth(req, res) {
  // server.js supplies the database check; without one only the process is reported.
  const isReady = req.app.locals.isDatabaseReady;
  const ready = isReady ? isReady() : true;
  res.status(ready ? 200 : 503).json({
    status: ready ? 'ok' : 'unavailable',
    service: 'accounts',
    timestamp: new Date().toISOString(),
  });
}
module.exports = { getHealth };
