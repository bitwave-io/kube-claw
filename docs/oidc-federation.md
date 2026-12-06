# Keyless cloud access: kube-claw as an OIDC issuer

kube-claw can give an agent access to Google Cloud (and AWS, Azure, Vault, or
anything else that trusts an external OpenID Connect issuer) **without a
long-lived key ever entering the pod**. The controller is an OIDC issuer: it
signs short-lived tokens that name an agent, and the cloud is configured to
trust them.

Access still goes through the normal approval flow. A *federated credential* is
a secret whose value is configuration (which cloud and identity to target), not
a key. An agent asks for it with `request_secret`, an approver clicks Approve in
Slack, and from then on that agent's pods receive tokens instead of a key.

| | Service-account key (secret) | Federated credential |
|---|---|---|
| What's in the pod | the key, valid until someone rotates it | a 10-minute token, refreshed while the grant is valid |
| If the agent leaks it | works anywhere, indefinitely | dead in minutes; scoped to one audience |
| Revoking the grant | stops future materialization; the copied key keeps working | minting stops immediately; cloud access ends within ~1h |
| Who's in the cloud's audit log | the service account | `agent:<namespace>:<agent>` (and the SA, if impersonating) |

## How it works

```text
controller (issuer)                         agent pod                         Google Cloud
──────────────────                          ─────────                         ────────────
RS256 keyring, Tink-encrypted in the store
publishes <issuer>/.well-known/openid-configuration ──────────────────────▶  WIF provider trusts
          <issuer>/.well-known/jwks.json                                     the issuer URL
grant valid? mint JWT ─────────────────────▶ <name>.token (refreshed ~every 6m)
  sub = agent:claw-agents:gcp-ops            <name>.json  (external_account)
  aud = https://iam.googleapis.com/<provider>  $GOOGLE_APPLICATION_CREDENTIALS
                                             gcloud / client lib ─── token ─▶ sts.googleapis.com
                                                                ◀── access token (≤1h)
```

- **Issuer URL** (`iss`): `--oidc-issuer-url`, defaulting to the public base URL
  (`--ui-base-url`, e.g. `https://claw.traego.com`). Discovery and keys are at
  `https://claw.traego.com/.well-known/openid-configuration` and
  `/.well-known/jwks.json`, served by the public listener (the chart's Ingress
  routes all of `/` there). Only public keys are published. The issuer URL is
  configured into every cloud that trusts it: don't change it once in use.
- **Token claims:** `iss`, `sub` = `agent:<namespace>:<agent>`, a single `aud`,
  `iat`, `nbf`, `exp` (10 minutes, capped at 15), `jti`, plus `agent`,
  `agent_namespace`, `run_id`, `image_digest`, `credential` (the federated
  credential's name), `approved_by` and `requested_by` (Slack user ids).
- **Who chooses what:** the subject comes from the run, the audience from the
  admin-set credential config. The pod only names the credential it wants, and
  only gets a token while it holds a live grant on it (same digest/spec-hash
  binding as any secret).
- **Keys:** one RS256 key is generated on first start and stored encrypted with
  the secret-authority master key, so it survives restarts. Rotate from the
  console (Secrets → Cloud federation → Rotate signing key); the last three keys
  stay published so tokens in flight keep verifying.

## Set up Google Cloud

The console page **Secrets → Cloud federation (OIDC)** shows these commands with
your issuer URL filled in. Once per GCP project:

```bash
PROJECT=my-project
PROJECT_NUMBER=$(gcloud projects describe $PROJECT --format='value(projectNumber)')

gcloud iam workload-identity-pools create kube-claw \
  --project=$PROJECT --location=global --display-name="kube-claw agents"

gcloud iam workload-identity-pools providers create-oidc claw \
  --project=$PROJECT --location=global --workload-identity-pool=kube-claw \
  --issuer-uri="https://claw.example.com" \
  --attribute-mapping="google.subject=assertion.sub,attribute.agent=assertion.agent,attribute.namespace=assertion.agent_namespace,attribute.credential=assertion.credential" \
  --attribute-condition="assertion.agent_namespace == 'claw-agents'"
```

Then give one agent access, either directly:

```bash
gcloud projects add-iam-policy-binding $PROJECT --role=roles/billing.viewer \
  --member="principal://iam.googleapis.com/projects/$PROJECT_NUMBER/locations/global/workloadIdentityPools/kube-claw/subject/agent:claw-agents:gcp-ops"
```

…or by letting it impersonate a service account (some APIs, and anything that
needs a service-account identity, require this):

```bash
gcloud iam service-accounts add-iam-policy-binding billing-reader@$PROJECT.iam.gserviceaccount.com \
  --role=roles/iam.workloadIdentityUser \
  --member="principal://iam.googleapis.com/projects/$PROJECT_NUMBER/locations/global/workloadIdentityPools/kube-claw/subject/agent:claw-agents:gcp-ops"
```

Finally add the credential in the console (or with the CLI):

```bash
claw secret create gcp-billing --type gcp-wif --granter U0123ABCD \
  --description "Read-only billing in my-project"
echo '{"provider":"projects/'$PROJECT_NUMBER'/locations/global/workloadIdentityPools/kube-claw/providers/claw",
       "serviceAccount":"billing-reader@my-project.iam.gserviceaccount.com"}' \
  | claw secret put gcp-billing --from-file /dev/stdin
```

`provider` must use the project **number**. `serviceAccount` is optional; leave
it out to use the federated principal directly. `audience` is optional and only
needed if you set custom allowed audiences on the provider.

### Issuer not reachable from the internet?

If the issuer URL isn't public https (a dev cluster, a private install), GCP
can't fetch the keys. Upload them instead: download the JWKS from the console
(**Download** next to "Keys (JWKS)") and add `--jwk-json-path=kube-claw-jwks.json`
to `create-oidc` (or `update-oidc`). GCP accepts up to 8 uploaded keys.
**Re-upload after every key rotation.**

## Other clouds (`oidc-token`)

An `oidc-token` credential delivers just the token file plus env vars you choose.
For AWS:

```json
{"audience": "sts.amazonaws.com",
 "tokenEnv": "AWS_WEB_IDENTITY_TOKEN_FILE",
 "env": {"AWS_ROLE_ARN": "arn:aws:iam::123456789012:role/claw-gcp-ops"}}
```

Create an IAM OIDC identity provider for the issuer URL with client id
`sts.amazonaws.com`, and a role whose trust policy matches
`<issuer host+path>:sub` (e.g. `claw.example.com:sub`) =
`agent:claw-agents:<agent>`. The AWS SDKs and CLI pick up
`AWS_WEB_IDENTITY_TOKEN_FILE` + `AWS_ROLE_ARN` on their own.

## What about GitLab?

GitLab can't accept a token from an outside issuer for its own API yet (it only
*issues* OIDC tokens, for CI jobs). Keep using a narrow project/group access
token through the secret store; see the console's *GitLab & GitHub tokens* guide.

## Honest bounds

- Revoking a grant stops minting at once and the pod deletes the token file on
  its next refresh, but an access token the cloud already issued stays valid for
  its lifetime (≤1h on GCP).
- Editing a credential's config applies to agents already granted it; they are
  not asked again. Treat config edits like changing a key's permissions.
- The issuer URL is the trust anchor. Anyone who controls the hostname, or the
  controller's master key, can mint tokens your clouds accept.
