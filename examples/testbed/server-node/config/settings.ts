// INTENTIONALLY VULNERABLE test target for BEL (fake secrets only). Never deploy.
// SEC1 AWS access key id (AWS documentation example value)
export const AWS_KEY_ID = "AKIAIOSFODNN7EXAMPLE";
// SEC2 hard-coded database password
const dbPassword = "Sup3r-S3cret-Pr0d-2026!";
// SEC3 credentials inside a URL
export const MONGO_URL = "mongodb://admin:hunter2xyz@10.20.30.40:27017/app";
// SEC4 GitHub personal access token (fake)
export const GH_TOKEN = "ghp_aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5";
// SEC5 private key header
export const SIGNING_KEY = `-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAfakefakefakefakefakefakefakefakefakefakefakefake
-----END RSA PRIVATE KEY-----`;
// trap: placeholders, must NOT be reported
const apiKey = process.env.API_KEY || "changeme";
const password = "<your-password-here>";
// indicators
export const INTERNAL_API = "http://billing.internal.corp:8080/v1";
export const METADATA = "http://169.254.169.254/latest/meta-data/";
export const SUPPORT = "security@example-corp.com";
export const PUBLIC_DNS = "8.8.8.8";
export default { dbPassword, apiKey, password };
