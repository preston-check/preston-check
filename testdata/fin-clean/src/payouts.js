const express = require('express');
const router = express.Router();

// The api key only enqueues; a second approver must release the payout.
router.post('/payouts', (req, res) => {
  if (req.headers['x-api-key'] !== process.env.PAYOUT_API_KEY) {
    return res.status(401).end();
  }
  const { amount, beneficiary } = req.body;
  queue.enqueue({ amount, beneficiary, requiresApproval: true });
  res.status(202).json({ pendingApproval: true });
});

// Listing is read-only and not an initiation endpoint.
router.get('/payments', (req, res) => {
  if (req.headers['x-api-key'] !== process.env.PAYOUT_API_KEY) return res.status(401).end();
  res.json(ledger.list());
});

module.exports = router;
