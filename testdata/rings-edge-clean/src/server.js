const express = require('express');
const fastify = require('fastify');
const app = express();
app.set('trust proxy', 1);
app.set('trust proxy', 'loopback');
app.set('trust proxy', ['10.0.0.0/8', '192.0.2.0/24']);
// app.set('trust proxy', true);
const api = fastify({ trustProxy: ['10.0.0.0/8'] });
const trustProxyNote = 'we never set trust proxy to true';
