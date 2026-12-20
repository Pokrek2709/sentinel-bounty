'use strict';
// Session restore: JSON only, validated against a schema.
const { z } = require('zod');
const SessionSchema = z.object({ userId: z.string(), role: z.enum(['user', 'admin']) });
function restoreSession(payload) {
  return SessionSchema.parse(JSON.parse(payload));
}
module.exports = { restoreSession };
