/*
 * Política por defecto de validadores RabbitDLP (Ferrispector CLI).
 * Cada regla llama al módulo `dlp` para rechazar coincidencias que solo
 * parecen un identificador. YARA-X upstream no compila `import "dlp"`, así
 * que el paquete incluye este archivo solo con Ferrispector CLI.
 * Ver docs/dlp/adr/0009-validator-rules-require-ferrispector-engine.md y
 * docs/dlp/adr/0026-default-validator-policy.md.
 *
 * Tarjeta y RUC son datos personales o financieros: siguen apagados hasta
 * que Privacidad acepte umbrales. El identificador AWS es credencial; el
 * agente lo deja en la lista extendida. Los patrones empiezan con un
 * literal de al menos dos bytes para no disparar slow_pattern.
 */

import "dlp"

rule B89_PII_PAYMENT_CARD_LUHN
{
  meta:
    policy_id = "B89-DLP-PII-004"
    policy_version = "1.0.0"
    title = "Payment card number confirmed by the Luhn checksum"
    category = "personal_identifier"
    severity = "medium"
    privacy = "opt-in; validate scope and false positives before activation"

  strings:
    // Two-digit issuer prefixes keep the fast-scan atom at two bytes. The
    // validator, not the prefix list, decides whether the digits are a card.
    $contiguous = /\b(?:22|23|24|25|26|27|30|34|35|36|37|38|40|41|42|43|44|45|46|47|48|49|51|52|53|54|55|60|62|64|65)[0-9]{11,17}\b/ ascii
    $groups = /\b(?:22|23|24|25|26|27|30|34|35|36|37|38|40|41|42|43|44|45|46|47|48|49|51|52|53|54|55|60|62|64|65)[0-9]{2}(?: [0-9]{4}){3}\b/ ascii
    $dashes = /\b(?:22|23|24|25|26|27|30|34|35|36|37|38|40|41|42|43|44|45|46|47|48|49|51|52|53|54|55|60|62|64|65)[0-9]{2}(?:-[0-9]{4}){3}\b/ ascii
    $amex = /\b(?:34|37)[0-9]{2} [0-9]{6} [0-9]{5}\b/ ascii

  condition:
    for any i in (1..#contiguous): (dlp.luhn(@contiguous[i], !contiguous[i])) or
    for any i in (1..#groups): (dlp.luhn(@groups[i], !groups[i])) or
    for any i in (1..#dashes): (dlp.luhn(@dashes[i], !dashes[i])) or
    for any i in (1..#amex): (dlp.luhn(@amex[i], !amex[i]))
}

rule B89_PII_PERU_RUC_VALID
{
  meta:
    policy_id = "B89-DLP-PII-005"
    policy_version = "1.0.0"
    title = "Peru RUC confirmed by prefix and check digit"
    category = "personal_identifier"
    severity = "medium"
    privacy = "opt-in; validate scope and false positives before activation"

  strings:
    $n = /\b(?:10|15|17|20)[0-9]{9}\b/ ascii

  condition:
    for any i in (1..#n): (dlp.ruc_valid(@n[i], !n[i]))
}

rule B89_CRED_AWS_ACCESS_KEY_ID
{
  meta:
    policy_id = "B89-DLP-CRED-011"
    policy_version = "1.0.0"
    title = "AWS access key ID confirmed by prefix and base32 shape"
    category = "credential"
    severity = "high"

  strings:
    // [A-Z0-9] is wider than base32 so a near-miss (0, 1, 8 or 9) still reaches
    // dlp.aws_key_id, which rejects it.
    $k = /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16}\b/ ascii

  condition:
    dlp.printable_ratio(0, filesize) > 0.8 and
    for any i in (1..#k): (dlp.aws_key_id(@k[i], !k[i]))
}
