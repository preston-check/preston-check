const secret = process.env.STRIPE_WEBHOOK_SECRET || '';
const sig = 'fixture';
if (sig) {
  verify(sig);
}
