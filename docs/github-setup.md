# GitHub launch checklist

This guide assumes the project repository will be `najuaircrack/terrabpf` with `main` as its default branch. If the destination changes, update the module path, the repository links in the docs, and `site_url` and `repo_url` in `mkdocs.yml`.

## 1. Create the public repository

Review the files you are about to publish. Build outputs are ignored. From the project root, stage the intended project files and create the initial commit as the repository owner.

```sh
git status --short
git add .
git diff --cached --stat
git commit -m "Prepare Terrabpf for open source"
gh repo create najuaircrack/terrabpf --public --source=. --remote=origin --push
```

If the repository already exists, use its configured remote and push the intended default branch instead. [Creating a GitHub repository](https://docs.github.com/en/repositories/creating-and-managing-repositories/creating-a-new-repository-from-existing-source-code)

## 2. Set About metadata and a preview

```sh
repo=najuaircrack/terrabpf
gh repo edit "$repo" \
  --description 'Linux XDP firewall with nftables-style rules, per-rule counters, and atomic policy reloads' \
  --add-topic linux,ebpf,xdp,nftables,firewall,packet-filtering,network-security,golang \
  --enable-issues --enable-wiki
```

Under **Settings → General → Social preview**, upload `assets/brand/social-preview.png`. It is 1280 × 640. Use the repository description as the short directory listing. [Social preview settings](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/customizing-your-repositorys-social-media-preview)

## 3. Publish the GitHub Wiki

In **Settings → General**, enable the wiki and restrict editing to people with write access. Open **Wiki** and save an initial page named **Home** to initialize its Git repository. Then export the reviewed pages from this checkout.

```sh
git clone https://github.com/najuaircrack/terrabpf.wiki.git ../terrabpf-wiki
python3 tools/docs.py wiki ../terrabpf-wiki
git -C ../terrabpf-wiki status --short
git -C ../terrabpf-wiki add '*.md'
git -C ../terrabpf-wiki diff --cached --stat
git -C ../terrabpf-wiki commit -m "Publish the Terrabpf operator guide"
git -C ../terrabpf-wiki push
```

Edit `wiki/` through normal pull requests. Rerun the export after updates. The export writes the tracked pages to the destination and keeps extra wiki pages. [Editing GitHub Wiki pages](https://docs.github.com/en/communities/documenting-your-project-with-wikis/adding-or-editing-wiki-pages)

## 4. Enable the searchable documentation site

Open **Settings → Pages**, choose **GitHub Actions** as the source, and run **Deploy documentation** from the default branch. After it succeeds, set the public site as the repository homepage.

```sh
gh repo edit "$repo" --homepage https://najuaircrack.github.io/terrabpf/
gh variable set TERRABPF_PUBLISH_DOCS --body true --repo "$repo"
```

The variable enables automatic deployment for documentation changes on `main`. The site uses canonical URLs, page descriptions, a sitemap, and the social preview. The site is important for discovery because GitHub search-engine indexing for wikis requires 500 stars and restricted editing. [About GitHub Wikis](https://docs.github.com/en/communities/documenting-your-project-with-wikis/about-wikis) · [GitHub Pages publishing sources](https://docs.github.com/en/pages/getting-started-with-github-pages/configuring-a-publishing-source-for-your-github-pages-site)

Build and preview locally with Python 3.10 or newer.

```sh
python3 -m pip install -r docs/requirements.txt
python3 tools/docs.py check
python3 tools/docs.py pages
python3 -m mkdocs build --strict
python3 -m mkdocs serve
```

## 5. Configure security and reviews

- Enable private vulnerability reporting under **Settings → Advanced Security**, or run `gh api -X PUT "repos/$repo/private-vulnerability-reporting"`. Open the repository's **Security** tab and verify that the reporting option appears.
- Let the first CI run finish. Add a ruleset for `main` requiring pull requests and the **Required checks** status. Protect release tags so only maintainers can create or update them. Keep the default Actions token read-only. The release and Pages workflows request scoped write permissions where needed.
- Review issue templates, the security policy, and the contribution guide. Use the issue tracker for ordinary bugs and feature requests.
- Keep claims about supported kernels, architectures, drivers, and throughput tied to recorded verification.

[Private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/working-with-repository-security-advisories/configuring-private-vulnerability-reporting-for-a-repository) · [Repository rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets)

## 6. Prepare the first release

Move the relevant changes from **Unreleased** under a version in [CHANGELOG](../CHANGELOG.md). After the reviewed commit lands on `main` and CI passes, create an annotated version tag. Use the version you intend to release.

```sh
git tag -a v0.1.0 -m "Terrabpf v0.1.0"
git push origin v0.1.0
```

The release workflow runs CI, builds Linux amd64 and arm64 archives, computes SHA-256 checksums, and prepares a draft GitHub release. Confirm both archives, verify each checksum against `SHA256SUMS`, review the notes, and publish the draft. A tag such as `v0.1.0-rc.1` prepares a prerelease.
