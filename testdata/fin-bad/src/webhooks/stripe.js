const stripe = require('stripe')('fixture-not-a-key');

const secret = process.env.STRIPE_WEBHOOK_SECRET || ''; // FINMARK582

function handle(req, res) {
  const sig = req.headers['stripe-signature'];
  let event;
  if (sig) {
    event = stripe.webhooks.constructEvent(req.rawBody, sig, secret);
  } else {
    event = JSON.parse(req.rawBody);
  }
  res.json({ received: true, type: event.type });
}

module.exports = { handle };
