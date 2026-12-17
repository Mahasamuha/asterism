#!/bin/sh
set -e

echo "Applying pending migrations..."
node_modules/.bin/prisma migrate deploy --schema=prisma/schema.prisma

echo "Starting asterism..."
exec node dist/server.js
