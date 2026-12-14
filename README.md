# ADPulse → DefectDojo

Offline, standard-library-only Python 3.9+ converter. No scanner execution, credentials, API calls or network access. The input is the ADPulse JSON report, not console text or HTML.

## Run without installation

```sh
python3 adpulse_dojo.py validate report.json
python3 adpulse_dojo.py convert report.json -o defectdojo.json
```

Optional installation in a virtual environment: `pip install .` (build tooling may require access to a package index). Then replace `python3 adpulse_dojo.py` with `adpulse-dojo`. Both commands accept `-` for stdin; conversion defaults to stdout, with status on stderr. Output files are replaced atomically. Exit status 1 indicates conversion or I/O failure; argparse usage errors return 2.

## Import

In DefectDojo, open the relevant engagement, import scan results, select **Generic Findings Import**, and upload the generated JSON. Use a consistent test for subsequent reimports. Review the findings and deduplication settings before enabling automatic closure of missing findings, particularly for empty or incomplete reports. Stable IDs alone do not guarantee deduplication; configure matching appropriately for your version.

## Mapping

- Root: `domain`, `findings` required; `dc_ip` optional.
- Finding: `category`, `title`, `severity`, `description` required.
- `details`, `risk_score` and domain context are appended to description; recommendation maps to mitigation and references to references (structured values serialized as JSON text).
- CRITICAL/HIGH/MEDIUM/MODERATE/LOW/INFO/INFORMATIONAL map to the five supported DefectDojo severities.
- Identity retains the previous `adpulse:<domain>:<category>:<title>` convention. IDs exceeding 500 characters use a deterministic SHA-256 fallback. Identity collisions and unknown severities fail rather than silently dropping findings. Title/category/domain changes can change identity.
- Findings are active but not manually verified. No `duplicate`, `false_p` or `out_of_scope` fields are emitted. Report-level scan time, stats and aggregate risk are not imported as findings. No CVSS/CWE values are invented.

## Testing

`python3 -m unittest discover -s tests -v`

The example is synthetic; the converter is reconstructed from the previously described ADPulse schema, not a recovered original source file. Live import into a running DefectDojo instance and real ADPulse version compatibility have not been tested. Reports can contain sensitive directory information; keep input and output protected and out of public repositories.

Reference: https://docs.defectdojo.com/supported_tools/parsers/file/generic/
