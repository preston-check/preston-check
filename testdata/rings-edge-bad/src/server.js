const express = require('express');
const fastify = require('fastify');
const app = express();
app.set('trust proxy', true); // RINGSMARK605F every peer may write X-Forwarded-For
app.enable('trust proxy');
const api = fastify({ trustProxy: true });
