function getHealth(req, res) {
  res.status(200).json({ status: 'ok', service: 'accounts', timestamp: new Date().toISOString() });
}
module.exports = { getHealth };
