# Agent Skills

A collection of reusable skills for AI coding agents, maintained by
[qingshu-ui](https://github.com/qingshu-ui).

## Install

The repository uses the `skills/<skill-name>/SKILL.md` layout understood by the
[`skills`](https://github.com/vercel-labs/skills) CLI.

```bash
# List the skills available in this repository
npx skills add qingshu-ui/qingshu-skills --list

# Install one skill into the current project
npx skills add qingshu-ui/qingshu-skills --skill flutter-ad-removal

# Install every skill in the repository
npx skills add qingshu-ui/qingshu-skills --skill '*'

# Install globally instead
npx skills add qingshu-ui/qingshu-skills --skill android-reverse-engineering -g
```

The CLI detects your installed agents and asks where to install the skill.
You can also pass `--agent <name>` and `-y` for an unattended install.

## Available skills

| Skill | What it helps with |
|---|---|
| [android-reverse-engineering](skills/android-reverse-engineering/SKILL.md) | Inspecting Android APKs, diagnosing emulator/ABI and adb problems, capturing and understanding custom network envelopes, and extracting HLS media. Includes stdlib Python and dependency-free Node helpers. |
| [flutter-ad-removal](skills/flutter-ad-removal/SKILL.md) | Removing ads from an Android Flutter app you own or are authorized to modify. Covers the source, bundled-asset, and Dart AOT layers, including collapsing the empty placeholder left behind, then rebuilding, signing, and verifying the APK. |

Both skills include detailed references, reusable scripts, and evaluation
prompts. Their examples are generic or synthetic. The repository contains no
capture logs, credentials, private keys, APKs, or downloaded media.

## Add or update a skill

1. Create `skills/<skill-name>/SKILL.md` with YAML front matter containing
   `name` and `description`. Put optional scripts in `scripts/` and detailed
   guidance in `references/`.
2. Keep the skill reusable beyond one target. Use placeholders or synthetic
   examples instead of real accounts, captures, private keys, or personal paths.
3. Preview the repository with `npx skills add qingshu-ui/qingshu-skills --list`
   and smoke-test an install.
4. Commit the change using a Conventional Commit message.

## Scope

These skills describe security research and software modification for apps and
accounts you own or are explicitly authorized to test. They do not grant
permission to bypass terms of service or access controls. See each skill's
scope and privacy guidance before using it.
