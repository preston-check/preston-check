const stripe = require('stripe')('fixture-not-a-key');

const secret = process.env.STRIPE_WEBHOOK_SECRET;
if (!secret) throw new Error('STRIPE_WEBHOOK_SECRET is not set');

// Empty defaults on values that are not secrets must not be flagged.
const region = process.env.AWS_REGION || '';
const hookUrl = process.env.WEBHOOK_URL || '';

function handle(req, res) {
  const signature = req.headers['stripe-signature'];
  if (!signature) {
    return res.status(400).end();
  }
  const event = stripe.webhooks.constructEvent(req.rawBody, signature, secret);
  res.json({ received: true, type: event.type, region, hookUrl });
}

module.exports = { handle };
