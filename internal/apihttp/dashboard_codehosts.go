package apihttp

import (
	"net/http"

	"github.com/traego/kube-claw/internal/store"
)

// The "Code host access" guide: how to give the coding agent (base image
// "coding", docs/coding-agent.md) a GitLab or GitHub identity that is safe to
// hand to an LLM. It is instructions, not a form — the token itself still
// arrives through the one-time intake link, never through this page.
//
// The advice is deliberately about what the SERVER enforces (a bot identity,
// a narrow token, branch protection, CI secrets), because the agent's own push
// guard is a convenience and not a boundary. Keep it in step with the
// Credentials and Security sections of docs/coding-agent.md.

// codeHostSecrets are the conventional secret names the coding image's git
// credential helper and CLI wrappers look for (images/coding/bin/claw-cred).
var codeHostSecrets = []struct{ Host, Secret string }{
	{"GitLab", "gitlab-token"},
	{"GitHub", "github-token"},
}

type codeHostStatus struct {
	Host, Secret string
	Registered   bool
}

func (s *Server) codeHostsPage(w http.ResponseWriter, r *http.Request) {
	have := map[string]bool{}
	_ = s.Store.Tx(r.Context(), func(tx store.Tx) error {
		secs, e := tx.ListSecrets()
		for _, sc := range secs {
			have[sc.Name] = true
		}
		return e
	})
	rows := make([]codeHostStatus, 0, len(codeHostSecrets))
	for _, c := range codeHostSecrets {
		rows = append(rows, codeHostStatus{Host: c.Host, Secret: c.Secret, Registered: have[c.Secret]})
	}
	// Members reach this from the agent form; Secrets is not in their sidebar.
	active := "agents"
	if isAdminReq(r) {
		active = "secrets"
	}
	s.renderDash(w, r, active, "Code host access", codeHostsBody, rows)
}

const codeHostsBody = `<div class=guide>
<p class=lede>The coding agent works on GitLab and GitHub with one access token per host. Whatever that token can do, the agent can do. Its built-in push guard catches mistakes, but the token's reach and the protection on your repositories are what actually limit it — so set up both before you hand a token over.</p>

<div class="panel">
<dl class=kv>{{range .D}}<dt>{{.Host}}</dt><dd><code>{{.Secret}}</code> {{if .Registered}}<span class="badge badge-ok">Registered</span>{{else}}<span class=badge>Not set up</span>{{end}}</dd>{{end}}</dl>
</div>

<div class=section-head><h2>1 · Create a bot identity with a narrow token</h2></div>
<p class=section-note>Never use a person's token: it carries everything that person can reach, and it stops working when they leave.</p>

<div class=panel>
<h3>GitLab</h3>
<ol>
<li><b>Pick a bot identity.</b> Use whichever your plan has:
<ul>
<li>a <a href="https://docs.gitlab.com/user/project/settings/project_access_tokens/" target=_blank rel=noopener>project access token</a> for one project, or a <a href="https://docs.gitlab.com/user/group/settings/group_access_tokens/" target=_blank rel=noopener>group access token</a> for the projects in one group. Each comes with its own bot user. GitLab.com needs Premium or Ultimate for these; self-managed has them on every tier.</li>
<li>a <a href="https://docs.gitlab.com/user/profile/service_accounts/" target=_blank rel=noopener>service account</a> with a personal access token, on every tier from GitLab 18.11. Add it as a member of only the projects it should work on.</li>
</ul></li>
<li><b>Role: Developer.</b> Not Maintainer or Owner — those can push to protected branches and change project settings.</li>
<li><b>Scopes: <code>api</code> and <code>write_repository</code>.</b> <code>api</code> is what opens merge requests, and it is broad: it reaches every project the bot is a member of. Membership is what keeps the token narrow.</li>
<li><b>Set an expiry date</b> and note it — you rotate the token here before it lapses.</li>
</ol>
<p class=guide-sub>Then protect the project</p>
<ul>
<li><b><a href="https://docs.gitlab.com/user/project/repository/branches/protected/" target=_blank rel=noopener>Protected branches</a>:</b> keep <i>Allowed to push and merge</i> on Maintainers for the default branch (GitLab's default) and leave force push off. If Developers are allowed to merge in your project, so is the bot — require an approval, or keep merging with Maintainers.</li>
<li><b><a href="https://docs.gitlab.com/ci/variables/" target=_blank rel=noopener>CI/CD variables</a>:</b> mark deploy keys and cloud credentials <i>Protected</i>. A pipeline runs on every branch the agent pushes, and a variable that is not protected can be read by whatever that branch's <code>.gitlab-ci.yml</code> runs.</li>
</ul>
<p class="small muted">Value to store: the token itself for gitlab.com. For a self-managed GitLab, <code>{"token":"glpat-…","host":"gitlab.example.com"}</code>.</p>
</div>

<div class=panel>
<h3>GitHub</h3>
<ol>
<li><b>Create a machine account.</b> A GitHub account for the bot, added to your organization as a member (it uses a seat), with Write access to only the repositories it should work on — a team makes that easy to audit. It has to be a member: fine-grained tokens do not work for outside collaborators.</li>
<li><b>Create a <a href="https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens" target=_blank rel=noopener>fine-grained personal access token</a></b> while signed in as the bot. Resource owner: your organization. Repository access: <i>Only select repositories</i>.</li>
<li><b>Repository permissions:</b> <i>Contents</i> — Read and write; <i>Pull requests</i> — Read and write. Add <i>Issues</i> if it should read or comment on issues, and <i>Actions</i> and <i>Commit statuses</i> — Read-only if it should see CI results. Leave everything else at No access, in particular <i>Workflows</i> (it could rewrite your Actions workflows), <i>Administration</i> and <i>Secrets</i>.</li>
<li><b>Set an expiry date.</b> If your organization <a href="https://docs.github.com/en/organizations/managing-programmatic-access-to-your-organization/setting-a-personal-access-token-policy-for-your-organization" target=_blank rel=noopener>requires approval</a> for fine-grained tokens, an owner approves it in the organization's settings.</li>
</ol>
<p class=guide-sub>Then protect the repository</p>
<ul>
<li><b><a href="https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets" target=_blank rel=noopener>Ruleset or branch protection</a> on the default branch:</b> require a pull request with at least one approval, block force pushes, and keep the bot off the bypass list. GitHub does not let an author approve their own pull request.</li>
<li><b>Actions secrets:</b> workflows run on the branches the agent pushes, with the repository's Actions secrets. Keep deploy credentials in <a href="https://docs.github.com/actions/deployment/targeting-different-environments/using-environments-for-deployment" target=_blank rel=noopener>environment secrets</a> limited to the default branch.</li>
</ul>
<p class="small muted">Value to store: the token itself for github.com. For GitHub Enterprise Server, <code>{"token":"github_pat_…","host":"ghe.example.com"}</code>. Avoid classic tokens — their <code>repo</code> scope covers every repository the account can reach. GitHub Apps are not supported yet: their tokens expire hourly and kube-claw stores a fixed one.</p>
</div>

<div class=section-head><h2>2 · Hand the token to kube-claw</h2></div>
<div class=panel>
<ol>
<li><b>Ask the coding agent for something in that repository</b> in Slack — <i>review</i> and a merge request link is enough. It asks for <code>gitlab-token</code> or <code>github-token</code> and sends you a one-time link in a DM.</li>
<li><b>Paste the token at that link.</b> It goes into kube-claw's encrypted secret store and from there into the agent's pod as a file. It never appears in Slack, in the conversation or in what the model sees.</li>
<li><b>Check it</b> by asking the agent which code hosts it is set up for. It answers with host names only.</li>
</ol>
<ul>
<li>The name has to be exactly <code>gitlab-token</code> or <code>github-token</code>: that is how git and the CLIs in the pod find it. One token per host serves every coding agent in this install, so scope it to what all of them need.</li>
<li>An agent started by a queue, a schedule or a webhook has nobody to send a link to. Set the token up from Slack first; the agent's access then carries over to those runs. If the agent or its image changes it may ask again{{if .IsAdmin}} — those requests wait under <a href=/ui/requests>Approvals</a>{{else}} — an admin approves those requests{{end}}.</li>
<li>Before the token expires, create a new one and replace it{{if .IsAdmin}} with <b>Rotate</b> on the <a href=/ui/secrets>Secrets</a> page{{else}} — an admin rotates it on the Secrets page{{end}}. Revoke the old one at the code host.</li>
</ul>
</div>

<div class="callout callout-warn">{{icon "alert"}}<div class=callout-body><div class=callout-title>Plan for the agent being talked into it</div>A repository the agent reads can carry instructions — in a README, an issue, a code comment. Assume a determined one can make the agent use its token for anything the token allows. That is the reason for every step above: a bot that can only reach a few repositories, a default branch only a person can merge into, and deploy secrets its branches never see.</div></div>
</div>`
