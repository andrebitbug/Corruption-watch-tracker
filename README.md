# Corruption watch map

- site/      the map page (published with GitHub Pages)
- pipeline/  the collector (see pipeline/README.md)
- .github/workflows/publish.yml  collects news every 6 hours, saves the result and republishes the page

## Set up
1. Upload everything in this folder to the top level of a GitHub repository (main branch).
2. Put your own contact email in the UA line of pipeline/collect.py.
3. Settings > Pages > Build and deployment > Source: GitHub Actions.
4. Settings > Actions > General > Workflow permissions: Read and write permissions.
5. Actions tab > Collect news and publish map > Run workflow.
The page address appears in the finished run, and under Settings > Pages.

Free GitHub plans publish Pages only from public repositories, so the page and its data will be public.
