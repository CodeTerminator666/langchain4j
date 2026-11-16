"""Replaces with *** in the files matching the glob patterns in SCRUB_PATHS:
- every secret value in SECRETS_JSON, also escaped (HTML, XML, JSON), URL-encoded or Base64-encoded;
- everything that looks like a credential although it is no secret of the repository, for example an access token
  created while the tests run (see CREDENTIAL_PATTERNS).

Every secret is removed, but only credentials make the job fail: some secrets are not credentials (a deployment name
such as "gpt-4o-mini", a region, an endpoint) and show up in test output for good reasons. A secret counts as a
credential when its name says so (see CREDENTIAL_NAME) and its value is long enough to be one. Then the secret names
(never the values) and the files are listed in the step summary. What only looks like a credential is replaced
silently, because tests print fake keys on purpose.

Writes complete=true to GITHUB_OUTPUT once every file is cleaned, and the names of the credentials found as leaked.
An error before that (e.g. a file that cannot be read or written) ends the script without complete=true, so nothing
is uploaded."""

import base64
import glob
import html
import itertools
import json
import os
import re
import sys
import urllib.parse

MIN_LENGTH = 8  # shorter values (e.g. "true") would replace unrelated text
MIN_CREDENTIAL_LENGTH = 16
MIN_CREDENTIAL_LINE_LENGTH = 32  # a line of a multi-line credential, e.g. a block of a private key
CREDENTIAL_NAME = re.compile(r"KEY|TOKEN|SECRET|PASSWORD|PASSPHRASE|CREDENTIAL|PRIVATE|CONNECTION_STRING", re.IGNORECASE)

# (pattern, texts of which at least one must be in the content for the pattern to match (a fast pre-check),
#  whether the match must start a word). A leading \b would make the patterns much slower, see redact().
CREDENTIAL_PATTERNS = [
    # the value of an Authorization header, e.g. "Authorization: Bearer <token>" or "authorization=[Basic <token>]"
    (re.compile(rb"(?i)(authorization[\"']?\s*[:=]\s*[\[\"']?\s*(?:bearer|basic|token)?\s*)[A-Za-z0-9._~+/=-]{16,}"),
     (b"uthorization", b"UTHORIZATION"), False),
    (re.compile(rb"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{16,}"), (b"earer", b"EARER"), True),
    (re.compile(rb"()ya29\.[A-Za-z0-9._-]{16,}"), (b"ya29.",), True),  # Google OAuth access token
    (re.compile(rb"()sk-[A-Za-z0-9_-]{20,}"), (b"sk-",), True),  # OpenAI, Anthropic and others
    (re.compile(rb"()AIza[A-Za-z0-9_-]{35}"), (b"AIza",), True),  # Google API key
    (re.compile(rb"(-----BEGIN [A-Z ]*PRIVATE KEY-----).*?(?=-----END [A-Z ]*PRIVATE KEY-----)", re.DOTALL),
     (b"PRIVATE KEY-----",), False),
]


def xml_escaped_forms(value):
    """XML writers differ in how (and whether) they escape quotes, but always escape &, < and >."""
    base = value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    quotes = ['"', "&quot;", "&#34;"] if '"' in value else ['"']
    apostrophes = ["'", "&apos;", "&#39;", "&#x27;"] if "'" in value else ["'"]
    return {base.replace('"', quote).replace("'", apostrophe) for quote, apostrophe in itertools.product(quotes, apostrophes)}


def encoded_forms(value):
    return {
        value,
        html.escape(value),
        json.dumps(value)[1:-1],
        urllib.parse.quote(value, safe=""),
        base64.b64encode(value.encode()).decode().rstrip("="),
    } | xml_escaped_forms(value)


def json_strings(value):
    """The string values inside a secret that is a JSON document, e.g. the private key of a service account."""
    try:
        stack = [json.loads(value)]
    except ValueError:
        return
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            yield item
        elif isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)


def candidates(value):
    """Yields (text to remove, whether finding it means a credential leaked, if the secret is a credential)."""
    value = value.strip()
    yield value, len(value) >= MIN_CREDENTIAL_LENGTH
    texts = [value]
    for text in json_strings(value):
        yield text.strip(), False  # e.g. the e-mail address of a service account, which tests may print
        texts.append(text)
    for text in texts:
        if "\n" in text:
            for line in text.splitlines():
                line = line.strip()
                yield line, len(line) >= MIN_CREDENTIAL_LINE_LENGTH and not re.search(r"\s", line)


def secret_forms(secrets):
    """Returns {form: name of the secret if finding this form must fail the step, else None}."""
    forms = {}
    for name, value in secrets.items():
        credential = bool(CREDENTIAL_NAME.search(name))
        for candidate, long_enough in candidates(value):
            if len(candidate) < MIN_LENGTH:
                continue
            for form in encoded_forms(candidate):
                if credential and long_enough:
                    forms[form] = name
                else:
                    forms.setdefault(form, None)
    return forms


def files_to_clean(patterns):
    files = set()
    for pattern in patterns:
        for path in glob.glob(pattern, recursive=True):
            if os.path.isdir(path):
                files.update(os.path.join(root, name) for root, _, names in os.walk(path) for name in names)
            elif os.path.isfile(path):
                files.add(path)
    return sorted(files)


def clean(content, ordered_forms, forms):
    """Returns the cleaned content and the names of the credentials found in it."""
    # looked up before anything is replaced: a longer form that is no credential may contain one
    found = {forms[form] for form in ordered_forms if forms[form] and form.encode() in content}
    for form in ordered_forms:
        content = content.replace(form.encode(), b"***")
    for pattern, required_texts, word_start in CREDENTIAL_PATTERNS:
        if any(text in content for text in required_texts):
            content = pattern.sub(redact_word if word_start else rb"\1***", content)
    return content, found


def redact_word(match):
    """Redacts the match unless it continues a word: "task-executor-thread-pool" contains no OpenAI key."""
    before = match.string[match.start() - 1:match.start()]
    if before.isalnum() or before == b"_":
        return match.group(0)
    return match.group(1) + b"***"


def report(leaks):
    names = sorted({name for found in leaks.values() for name in found})
    print(f"::error::{', '.join(names)} was written to {len(leaks)} file(s) of test output. It has been replaced with "
          "*** before anything is published, but some test or library logs it: find it and stop it "
          "(the files are listed in the step summary).")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write("## Secrets removed from test output\n\n")
            f.write("These files contained a credential, now replaced with `***`. Find what logs it and stop it:\n\n")
            for path, found in sorted(leaks.items()):
                f.write(f"- `{path}`: {', '.join(sorted(found))}\n")
    return names


def write_outputs(**outputs):
    output_file = os.environ.get("GITHUB_OUTPUT")
    if output_file:
        with open(output_file, "a") as f:
            for key, value in outputs.items():
                f.write(f"{key}={value}\n")


def main():
    forms = secret_forms(json.loads(os.environ["SECRETS_JSON"]))
    ordered_forms = sorted(forms, key=len, reverse=True)
    patterns = [line.strip() for line in os.environ["SCRUB_PATHS"].splitlines()]
    patterns = [pattern for pattern in patterns if pattern and not pattern.startswith(("!", "#"))]
    leaks = {}  # file -> names of the credentials found in it
    for path in files_to_clean(patterns):
        with open(path, "rb") as f:
            original = f.read()
        cleaned, found = clean(original, ordered_forms, forms)
        if found:
            leaks[path] = found
        if cleaned != original:
            with open(path, "wb") as f:
                f.write(cleaned)

    leaked = report(leaks) if leaks else []
    write_outputs(complete="true", leaked=", ".join(leaked))
    return 0


if __name__ == "__main__":
    sys.exit(main())
