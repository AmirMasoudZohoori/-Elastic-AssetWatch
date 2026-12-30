Automatic discovery update
- New readable sources are discovered each scheduled cycle when monitoring is active; existing disabled sources remain disabled.
- Automatically created datasets import sender assets and link feeds. Existing manually configured auto-import settings are respected.
- Latest sample metadata supplies host/observer name and IP; agent.name is a fallback. Traffic endpoints are not automatically imported.
- Empty auto-import datasets without existing feeds can try alternate sender fields. Existing feeds are not silently remapped.
- Matching names/IPs are reused when compatible; ambiguous matches are logged rather than forcibly merged. One identity field per dataset remains a limitation. Shared IPs and inconsistent names can still cause ambiguous or duplicate records.
- Preserve var and .venv when upgrading. Restart run.sh. No Elasticsearch writes are required.
- Python syntax and shell syntax checked; live Elasticsearch integration not tested.
