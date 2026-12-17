-- CreateEnum
CREATE TYPE "LinkPolicy" AS ENUM ('required', 'optional');

-- AlterTable
ALTER TABLE "authorization_requests" ADD COLUMN     "approved_at" TIMESTAMP(3),
ADD COLUMN     "flow_ref" TEXT NOT NULL DEFAULT gen_random_uuid()::text,
ADD COLUMN     "link_code_challenge" TEXT,
ADD COLUMN     "link_code_expires_at" TIMESTAMP(3),
ADD COLUMN     "link_code_hash" TEXT,
ADD COLUMN     "link_nonce" TEXT;

-- AlterTable
ALTER TABLE "resource_servers" ADD COLUMN     "link_policy" "LinkPolicy" NOT NULL DEFAULT 'optional',
ADD COLUMN     "link_url" TEXT;

-- CreateIndex
CREATE UNIQUE INDEX "authorization_requests_flow_ref_key" ON "authorization_requests"("flow_ref");

-- CreateIndex
CREATE UNIQUE INDEX "authorization_requests_link_nonce_key" ON "authorization_requests"("link_nonce");

-- CreateIndex
CREATE UNIQUE INDEX "authorization_requests_link_code_hash_key" ON "authorization_requests"("link_code_hash");
