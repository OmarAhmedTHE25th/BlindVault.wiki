# Streaming CSV Parser & Tokenization

This page documents the RFC 4180 streaming CSV parser (`CsvStreamParser`) and deterministic 128-bit HMAC tokenizer (`TokenVault`) implemented in `include/vault/tokenizer.hpp` and `src/vault/tokenizer.cpp`.

---

## 1. `CsvStreamParser` — Bounded-Memory RFC 4180 State Machine

Traditional `std::getline()` CSV parsers fail on quoted fields containing embedded newlines (`\n` / `\r\n`) and allow an attacker to exhaust RAM with a single multi-gigabyte unquoted or quoted field. BlindVault replaces line-splitting with a character-level streaming state machine:

```mermaid
stateDiagram-v2
    [*] --> FieldStart
    FieldStart --> QuotedField : '"'
    FieldStart --> UnquotedField : other char
    FieldStart --> FieldStart : ',' (emit empty field)
    FieldStart --> FieldStart : '\n' (emit record if non-empty)
    FieldStart --> CrPending : '\r'

    UnquotedField --> FieldStart : ',' (emit field)
    UnquotedField --> FieldStart : '\n' (emit record)
    UnquotedField --> CrPending : '\r'
    UnquotedField --> Error : '"' (unescaped quote)

    QuotedField --> QuoteInQuoted : '"'
    QuotedField --> QuotedField : any char including '\n'/'\r'

    QuoteInQuoted --> QuotedField : '"' (escaped quote "")
    QuoteInQuoted --> FieldStart : ',' (emit field)
    QuoteInQuoted --> FieldStart : '\n' (emit record)
    QuoteInQuoted --> CrPending : '\r'
    QuoteInQuoted --> Error : other char (trailing junk after closing quote)

    CrPending --> FieldStart : '\n' (CRLF record end)
    CrPending --> FieldStart : other char (CR record end, reprocess char)
```

### 1.1 Configurable Memory Bounds (`CsvParserLimits`)

Before every character append or column push, `CsvStreamParser` enforces three hard caps:

| Limit Field | Default | Error Code on Breach |
| --- | --- | --- |
| `max_field_bytes` | `64 KiB` (`65,536` bytes) | `ParseError::FieldSizeLimitExceeded` |
| `max_record_bytes` | `1 MiB` (`1,048,576` bytes) | `ParseError::RecordSizeLimitExceeded` |
| `max_columns` | `64` columns | `ParseError::ColumnCountLimitExceeded` |

- **Memory Complexity:** Strictly `O(1)` with respect to total input file size, bounded by `CsvParserLimits::max_record_bytes`.
- **Zero Silent Data Loss:** Every structural violation — unclosed quote at EOF (`ParseError::UnclosedQuoteAtEof`), unescaped quote inside an unquoted field, trailing character after a closing quote, blank row in the middle of a batch, or column count `!= 8` — logs a descriptive `[BlindVault CSV Error]` message with record and physical line numbers and throws `CsvParseException` (`std::runtime_error`).
- **RAII Buffer Wiping:** `CsvStreamParser::~CsvStreamParser()` and `clear_buffers()` overwrite the full allocated capacity of `current_field_` and every field in `current_record_` with `OPENSSL_cleanse()`.

---

## 2. Banking CSV Schema (Strict 8 Columns)

Both `sanitize_csv_stream()` and `rehydrate_csv_stream()` enforce an exact 8-column banking transaction layout:

| Column Index | Raw Column Name | Sanitized Column Name | Egress Action |
| --- | --- | --- | --- |
| `0` | `tx_id` | `tx_id` | Preserved |
| `1` | `timestamp` | `timestamp` | Preserved |
| `2` | `customer_name` | `customer_token` | Replaced with 128-bit `TOK_<32-hex>` |
| `3` | `national_id` | `national_id_token` | Replaced with 128-bit `TOK_<32-hex>` |
| `4` | `iban` | `iban_token` | Replaced with 128-bit `TOK_<32-hex>` |
| `5` | `source_ip` | `ip_status` | Replaced with literal `REDACTED_IP` |
| `6` | `amount_egp` | `amount_egp` | Preserved |
| `7` | `merchant` | `merchant` | Preserved |

---

## 3. 128-Bit HMAC Tokenization & Collision Resolution

### 3.1 Token Format & Birthday Bound
- Earlier 64-bit tokens hit a 50% birthday collision probability around $2^{32} \approx 4.3 \times 10^9$ unique values.
- BlindVault truncates `HMAC-SHA256(pepper, raw_value)` to **128 bits** (`16` bytes = `32` lowercase hex chars) prefixed with `TOK_`, yielding a fixed 36-character token (`TOK_<32-hex>`) with a $2^{64}$ birthday bound.

### 3.2 Deterministic Collision Resolution (`TokenVault::compute_token_unlocked`)
When inserting `(token -> raw_value)` into `reverse_map_`, `emplace()` is always checked:
- **Attempt `0`:** `HMAC-SHA256(pepper, raw_value)[0..15]`
- **Attempt `k >= 1` (if `reverse_map_[candidate]` exists and maps to a *different* raw value):**
  ```text
  input_k = "blindvault:tok-collision:v1|" || uint64_be(k) || "|" || raw_value
  candidate_k = "TOK_" || hex(HMAC-SHA256(pepper, input_k)[0..15])
  ```
- Loops deterministically until a collision-free token is secured. Two distinct raw PII values can **never** silently alias to the same token.

### 3.3 Anti-Spoofing `TOK_` Prefix Validation (`tokenize_view_unlocked`)
A naive `raw_value.rfind("TOK_", 0) == 0` check would allow untrusted raw PII such as `"TOK_AcmeCorp"` or an unissued `"TOK_0123...cdef"` to bypass tokenization and leak verbatim to the cloud.

`tokenize_view_unlocked()` performs **strict two-step validation**:
1. **Exact Grammar Check (`is_valid_token_format`):** Length must be exactly `36` (`"TOK_"` followed by 32 valid lowercase hex characters `[0-9a-f]`).
2. **Active Vault Membership Check:** `reverse_map_.find(raw_value) != reverse_map_.end()`.

Only if **both** checks pass is `raw_value` treated as an already-issued token; otherwise it is treated as raw PII and tokenized normally.

---

## 4. Exception-Safe Plaintext Persistence (`vault_tokens.enc`)

- Inside `TokenVault::flush()` and `load_from_disk()`, decrypted `token\traw_value\n` serializations are built exclusively inside `vault_crypto::SecureString` (never plain `std::string`).
- Even if KMS key wrapping, encryption, or disk I/O throws midway through `flush()`, `~SecureString()` unconditionally wipes the entire allocated heap buffer via `OPENSSL_cleanse()`.
- Inside `sanitize_csv_stream()` and `rehydrate_csv_stream()`, `row_buf` is also a `SecureString`, guaranteeing full `.capacity()` erasure after processing a large CSV row followed by a smaller row.
