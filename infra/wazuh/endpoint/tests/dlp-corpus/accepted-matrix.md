# Matriz esperado/observado del corpus RabbitDLP

Corpus `2026.12.07-1` · motor yara-x-python 1.25.0 · Windows AMD64 · 2026-12-07T16:38:02Z
Reglas `b8a0cc86bbc2` · corpus `32fb504a526a` · 43/50 casos coinciden · 7 brechas conocidas · 0 inesperados

| Regla | Por defecto | Casos | VP | FN | FP | VN | Inesperados | Brechas conocidas |
|---|---|---|---|---|---|---|---|---|
| `B89_CRED_PRIVATE_KEY_PEM` | activa | 6 | 3 | 0 | 0 | 3 | — | — |
| `B89_CRED_GITHUB_TOKEN` | activa | 5 | 2 | 1 | 0 | 2 | — | github-utf16-gap |
| `B89_CRED_SLACK_TOKEN` | activa | 3 | 1 | 0 | 0 | 2 | — | — |
| `B89_CRED_GOOGLE_API_KEY` | activa | 2 | 1 | 0 | 0 | 1 | — | — |
| `B89_CRED_AZURE_STORAGE_KEY` | activa | 3 | 1 | 0 | 0 | 2 | — | — |
| `B89_CRED_OPENAI_API_KEY` | activa | 4 | 2 | 0 | 1 | 1 | — | openai-task-id-gap |
| `B89_CRED_AWS_ACCESS_KEY_PAIR` | apagada | 3 | 1 | 0 | 0 | 2 | — | — |
| `B89_SECRET_DATABASE_CONNECTION` | apagada | 5 | 2 | 0 | 1 | 2 | — | db-template-gap |
| `B89_SECRET_CREDENTIAL_ASSIGNMENT` | apagada | 3 | 1 | 0 | 1 | 1 | — | assignment-distant-gap |
| `B89_PII_PERU_DNI_CONTEXTUAL` | apagada | 6 | 3 | 0 | 1 | 2 | — | dni-distant-label-gap |
| `B89_PII_PERU_RUC_CONTEXTUAL` | apagada | 5 | 2 | 0 | 2 | 1 | — | ruc-inside-word-gap, ruc-bad-check-digit-gap |
| `B89_DLP_EXACT_FILE_FINGERPRINT` | activa | 3 | 2 | 0 | 0 | 1 | — | — |

| Caso | Regla | Tipo | Esperado | Observado | Resultado |
|---|---|---|---|---|---|
| pem-rsa-pos | B89_CRED_PRIVATE_KEY_PEM | positive | B89_CRED_PRIVATE_KEY_PEM | B89_CRED_PRIVATE_KEY_PEM | coincide |
| pem-openssh-pos | B89_CRED_PRIVATE_KEY_PEM | positive | B89_CRED_PRIVATE_KEY_PEM | B89_CRED_PRIVATE_KEY_PEM | coincide |
| pem-training-allowed | B89_CRED_PRIVATE_KEY_PEM | allowed | B89_CRED_PRIVATE_KEY_PEM | B89_CRED_PRIVATE_KEY_PEM | coincide |
| pem-public-neg | B89_CRED_PRIVATE_KEY_PEM | hard_negative | — | — | coincide |
| pem-certificate-neg | B89_CRED_PRIVATE_KEY_PEM | hard_negative | — | — | coincide |
| pem-encrypted-boundary | B89_CRED_PRIVATE_KEY_PEM | boundary | — | — | coincide |
| github-classic-pos | B89_CRED_GITHUB_TOKEN | positive | B89_CRED_GITHUB_TOKEN | B89_CRED_GITHUB_TOKEN | coincide |
| github-fine-grained-pos | B89_CRED_GITHUB_TOKEN | positive | B89_CRED_GITHUB_TOKEN | B89_CRED_GITHUB_TOKEN | coincide |
| github-placeholder-neg | B89_CRED_GITHUB_TOKEN | hard_negative | — | — | coincide |
| github-docs-neg | B89_CRED_GITHUB_TOKEN | hard_negative | — | — | coincide |
| github-utf16-gap | B89_CRED_GITHUB_TOKEN | positive | B89_CRED_GITHUB_TOKEN | — | brecha conocida |
| slack-bot-pos | B89_CRED_SLACK_TOKEN | positive | B89_CRED_SLACK_TOKEN | B89_CRED_SLACK_TOKEN | coincide |
| slack-short-neg | B89_CRED_SLACK_TOKEN | hard_negative | — | — | coincide |
| slack-docs-neg | B89_CRED_SLACK_TOKEN | hard_negative | — | — | coincide |
| google-api-key-pos | B89_CRED_GOOGLE_API_KEY | positive | B89_CRED_GOOGLE_API_KEY | B89_CRED_GOOGLE_API_KEY | coincide |
| google-truncated-neg | B89_CRED_GOOGLE_API_KEY | hard_negative | — | — | coincide |
| azure-storage-pos | B89_CRED_AZURE_STORAGE_KEY | positive | B89_CRED_AZURE_STORAGE_KEY | B89_CRED_AZURE_STORAGE_KEY | coincide |
| azure-placeholder-neg | B89_CRED_AZURE_STORAGE_KEY | hard_negative | — | — | coincide |
| azure-sas-neg | B89_CRED_AZURE_STORAGE_KEY | hard_negative | — | — | coincide |
| openai-project-pos | B89_CRED_OPENAI_API_KEY | positive | B89_CRED_OPENAI_API_KEY | B89_CRED_OPENAI_API_KEY | coincide |
| openai-legacy-pos | B89_CRED_OPENAI_API_KEY | positive | B89_CRED_OPENAI_API_KEY | B89_CRED_OPENAI_API_KEY | coincide |
| openai-short-neg | B89_CRED_OPENAI_API_KEY | hard_negative | — | — | coincide |
| openai-task-id-gap | B89_CRED_OPENAI_API_KEY | hard_negative | — | B89_CRED_OPENAI_API_KEY | brecha conocida |
| aws-pair-pos | B89_CRED_AWS_ACCESS_KEY_PAIR | positive | B89_CRED_AWS_ACCESS_KEY_PAIR | B89_CRED_AWS_ACCESS_KEY_PAIR | coincide |
| aws-id-only-neg | B89_CRED_AWS_ACCESS_KEY_PAIR | hard_negative | — | — | coincide |
| aws-secret-only-neg | B89_CRED_AWS_ACCESS_KEY_PAIR | hard_negative | — | — | coincide |
| db-postgres-pos | B89_SECRET_DATABASE_CONNECTION | positive | B89_SECRET_DATABASE_CONNECTION | B89_SECRET_DATABASE_CONNECTION | coincide |
| db-mongodb-pos | B89_SECRET_DATABASE_CONNECTION | positive | B89_SECRET_DATABASE_CONNECTION | B89_SECRET_DATABASE_CONNECTION | coincide |
| db-no-password-neg | B89_SECRET_DATABASE_CONNECTION | hard_negative | — | — | coincide |
| db-short-password-neg | B89_SECRET_DATABASE_CONNECTION | hard_negative | — | — | coincide |
| db-template-gap | B89_SECRET_DATABASE_CONNECTION | hard_negative | — | B89_SECRET_DATABASE_CONNECTION | brecha conocida |
| assignment-pos | B89_SECRET_CREDENTIAL_ASSIGNMENT | positive | B89_SECRET_CREDENTIAL_ASSIGNMENT | B89_SECRET_CREDENTIAL_ASSIGNMENT | coincide |
| assignment-masked-neg | B89_SECRET_CREDENTIAL_ASSIGNMENT | hard_negative | — | — | coincide |
| assignment-distant-gap | B89_SECRET_CREDENTIAL_ASSIGNMENT | hard_negative | — | B89_SECRET_CREDENTIAL_ASSIGNMENT | brecha conocida |
| dni-form-pos | B89_PII_PERU_DNI_CONTEXTUAL | positive | B89_PII_PERU_DNI_CONTEXTUAL | B89_PII_PERU_DNI_CONTEXTUAL | coincide |
| dni-long-label-pos | B89_PII_PERU_DNI_CONTEXTUAL | positive | B89_PII_PERU_DNI_CONTEXTUAL | B89_PII_PERU_DNI_CONTEXTUAL | coincide |
| dni-allowed-template | B89_PII_PERU_DNI_CONTEXTUAL | allowed | B89_PII_PERU_DNI_CONTEXTUAL | B89_PII_PERU_DNI_CONTEXTUAL | coincide |
| dni-isolated-neg | B89_PII_PERU_DNI_CONTEXTUAL | hard_negative | — | — | coincide |
| dni-nine-digits-neg | B89_PII_PERU_DNI_CONTEXTUAL | hard_negative | — | — | coincide |
| dni-distant-label-gap | B89_PII_PERU_DNI_CONTEXTUAL | hard_negative | — | B89_PII_PERU_DNI_CONTEXTUAL | brecha conocida |
| ruc-natural-pos | B89_PII_PERU_RUC_CONTEXTUAL | positive | B89_PII_PERU_RUC_CONTEXTUAL | B89_PII_PERU_RUC_CONTEXTUAL | coincide |
| ruc-company-pos | B89_PII_PERU_RUC_CONTEXTUAL | positive | B89_PII_PERU_RUC_CONTEXTUAL | B89_PII_PERU_RUC_CONTEXTUAL | coincide |
| ruc-isolated-neg | B89_PII_PERU_RUC_CONTEXTUAL | hard_negative | — | — | coincide |
| ruc-inside-word-gap | B89_PII_PERU_RUC_CONTEXTUAL | hard_negative | — | B89_PII_PERU_RUC_CONTEXTUAL | brecha conocida |
| ruc-bad-check-digit-gap | B89_PII_PERU_RUC_CONTEXTUAL | hard_negative | — | B89_PII_PERU_RUC_CONTEXTUAL | brecha conocida |
| fingerprint-original | B89_DLP_EXACT_FILE_FINGERPRINT | positive | B89_DLP_EXACT_FILE_FINGERPRINT | B89_DLP_EXACT_FILE_FINGERPRINT | coincide |
| fingerprint-copy | B89_DLP_EXACT_FILE_FINGERPRINT | positive | B89_DLP_EXACT_FILE_FINGERPRINT | B89_DLP_EXACT_FILE_FINGERPRINT | coincide |
| fingerprint-one-byte-neg | B89_DLP_EXACT_FILE_FINGERPRINT | hard_negative | — | — | coincide |
| benign-notes | none | hard_negative | — | — | coincide |
| benign-amounts-csv | none | hard_negative | — | — | coincide |
