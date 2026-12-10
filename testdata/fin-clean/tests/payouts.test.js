router.post('/payouts', (req, res) => {
  if (req.headers['x-api-key'] !== process.env.PAYOUT_API_KEY) return res.status(401).end();
  ledger.pay(req.body.beneficiary, req.body.amount);
});
