const express = require('express');
const router = express.Router();

router.post('/payouts', (req, res) => { // FINMARK585
  if (req.headers['x-api-key'] !== process.env.PAYOUT_API_KEY) {
    return res.status(401).end();
  }
  const { amount, beneficiary } = req.body;
  ledger.pay(beneficiary, amount);
  res.status(202).json({ queued: true });
});

module.exports = router;
