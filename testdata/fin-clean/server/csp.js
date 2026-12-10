const helmet = require('helmet');

// unsafe-inline for styles is a lesser problem and *.example.test is not a bare wildcard.
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: [
        "'self'",
        "'unsafe-inline'",
      ],
      connectSrc: ["'self'", "*.example.test"],
    },
  },
}));
