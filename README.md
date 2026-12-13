# Sean-McRae.github.io

Sean McRae's site and the documentation for Labyrinth, served from `main` via GitHub Pages at
https://sean-mcrae.github.io/.

Every page here is generated. The source lives in the Labyrinth repository under `site/`:
skill, plugin and doctrine pages are built from the plugins' own `SKILL.md`, `README.md` and
manifests, so the docs can't drift from the code. To rebuild, from a Labyrinth checkout:

    python3 site/build.py --out ../sean-mcrae.github.io

The build only replaces files it wrote before (listed in `.labyrinth-site.json`) and never touches
`.git`, `CNAME` or this README. Plain HTML, CSS and a little vanilla JS: no framework, no trackers,
no third-party fonts.

The previous "Novel Exploits" blog is preserved in full on the `archive/novel-exploits-blog` branch.
