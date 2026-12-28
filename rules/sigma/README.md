# Sigma rules

Eleven community rules from [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma),
release [r2026-07-01](https://github.com/SigmaHQ/sigma/releases/tag/r2026-07-01),
copied **unmodified**. Their authors are named in each file and in every alert.

They are licensed under the
[Detection Rule License (DRL) 1.1](https://github.com/SigmaHQ/Detection-Rule-License),
not under this repository's license.

| Rule | Path in SigmaHQ |
|---|---|
| `windows/proc_creation_win_certutil_download.yml` | `rules/windows/process_creation/` |
| `windows/proc_creation_win_rundll32_process_dump_via_comsvcs.yml` | `rules/windows/process_creation/` |
| `windows/proc_creation_win_schtasks_creation_temp_folder.yml` | `rules/windows/process_creation/` |
| `windows/proc_creation_win_susp_shadow_copies_deletion.yml` | `rules/windows/process_creation/` |
| `windows/proc_creation_win_whoami_priv_discovery.yml` | `rules/windows/process_creation/` |
| `windows/win_system_service_install_sysinternals_psexec.yml` | `rules/windows/builtin/system/service_control_manager/` |
| `aws/aws_cloudtrail_disable_logging.yml` | `rules/cloud/aws/cloudtrail/` |
| `aws/aws_cloudtrail_vpc_flow_logs_deleted.yml` | `rules/cloud/aws/cloudtrail/` |
| `aws/aws_update_login_profile.yml` | `rules/cloud/aws/cloudtrail/` |
| `web/web_jndi_exploit.yml` | `rules/web/webserver_generic/` |
| `web/web_path_traversal_exploitation_attempt.yml` | `rules/web/webserver_generic/` |

Each rule has a folder of the same name in [tests/replay/](../../tests/replay).
