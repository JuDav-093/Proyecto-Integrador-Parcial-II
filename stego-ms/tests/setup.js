// Configure verification from the same ephemeral pair used to sign the fixtures.
process.env.AUTH_PUBLIC_KEY = require('./fixtures/testKeys').publicKey;

// Keep the audit log out of the test output (tests that verify it install their own sink).
require('../src/utils/audit').setSink(() => {});
