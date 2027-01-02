"""The code profile's filter: code constructs are not secrets, values still are."""

import random

import pytest

from safestream_redactor import Redactor

CODE = Redactor(profile="code")
DEFAULT = Redactor()


def secrets(r: Redactor, text: str) -> list[str]:
    return [d.text for d in r.detect(text) if d.entity_type.value in ("secret", "api_key")]


@pytest.mark.parametrize(
    "line",
    [
        "Token:             p.token,",  # field reference
        "AuthPassword:   form.AuthPassword,",
        "ClientSecret:                  clientSecret,",  # variable
        "password: string",  # type annotation
        "def verify_password_reset_token(token: str) -> str | None:",
        "password: ${{ secrets.DOCKERHUB_TOKEN }}",  # template
        'return nil, fmt.Errorf("read token: %w", err)',
        "token = getUserToken(t, normalUsername, scope)",  # call
        "const token = this.extractTokenFromHeader(request);",
        '"install.admin_password": "管理员密码",',  # translated label
        '"access_token": "Åtkomsttoken",',
        '"token": "CatsService",',  # word-built name
        "inject: [{ token: 'MISSING_DEP', optional: true }],",
        '"token": "token-value",',
        'nginx.ingress.kubernetes.io/auth-secret: "default/basic-auth"',  # path
        "token_hash: b8d3962425466b6709b9ac51446f93260c54afe8e7b6d3686e34f991fb8a89",
        '"_shasum": "e713762e7d3e32fed803115cf93e04bca9fcc9a6",',  # digest
        "* [`e0023c0`](https://github.com/npm/npm/commit/e0023c089ded9161fbcbe544f12b07e12e3e5729)",
        "packageRpmContent := rpmContentFromGzipBase64(t, packageRpmGzipBase64)",
        "Uint8Array.from(atob('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8'))",
    ],
)
def test_code_constructs_are_not_secrets(line):
    assert secrets(CODE, line) == []


@pytest.mark.parametrize(
    ("line", "value"),
    [
        ('password = "kq7#Vb2xLp9w"', "kq7#Vb2xLp9w"),
        ("DB_PASSWORD=Zx81mQ0vTq3w", "Zx81mQ0vTq3w"),
        ('api_key: "aB3dE5fG7hJ9kL1mN3pQ5rS7tU"', "aB3dE5fG7hJ9kL1mN3pQ5rS7tU"),
        ('"db": "host=db user=app password=gxp3uK.OI dbname=x"', "gxp3uK.OI"),
        # obfuscated word-shaped values (CredData keeps the case pattern): random
        # letters are not words
        ('password = "Xqvbtrk-Wzlpnf-4821"', "Xqvbtrk-Wzlpnf-4821"),
        ("token: xmzycnt.dxsgoj.hjslnh", "xmzycnt.dxsgoj.hjslnh"),
        ("secret = QvnrTbzwXklq", "QvnrTbzwXklq"),
        # a secret-like key keeps a digest-shaped value
        (
            "API_TOKEN=e713762e7d3e32fed803115cf93e04bca9fcc9a6",
            "e713762e7d3e32fed803115cf93e04bca9fcc9a6",
        ),
        (
            "session = 9KhgCRIx/AmzC8xqYJTZRrnO8OW2Pxyl2DIMZSBOr0oD",
            "9KhgCRIx/AmzC8xqYJTZRrnO8OW2Pxyl2DIMZSBOr0oD",
        ),
    ],
)
def test_values_are_still_secrets(line, value):
    assert any(value in s for s in secrets(CODE, line)), secrets(CODE, line)


def test_vendor_formats_are_never_filtered():
    text = "token: p.token  key = AKIAIOSFODNN7EXAMPLE  gh = ghp_" + "a1B2c3D4e5F6g7H8i9J0" * 2
    types = {d.entity_type.value for d in CODE.detect(text)}
    assert {"aws_key", "github_token"} <= types


def test_default_profile_is_unchanged():
    # in a log an unquoted value is a value
    assert secrets(DEFAULT, "Token: p.token") != []
    assert "code_filter" not in DEFAULT.detector_names


def test_explicit_flag_wins_over_profile():
    assert "code_filter" not in Redactor(profile="code", use_code_filter=False).detector_names
    assert "code_filter" in Redactor(use_code_filter=True).detector_names


def test_streaming_equals_whole_document():
    rng = random.Random(7)
    lines = [
        "Token:             p.token,",
        'password = "kq7#Vb2xLp9w"',
        '"_shasum": "e713762e7d3e32fed803115cf93e04bca9fcc9a6",',
        "secret: ${{ secrets.X }}",
        'api_key: "aB3dE5fG7hJ9kL1mN3pQ5rS7tU" and more text here',
        "plain line without anything",
    ]
    text = "\n".join(rng.choice(lines) for _ in range(4000))
    r = Redactor(profile="code", chunk_size=1024, overlap=CODE.min_safe_overlap)
    whole = r.redact(text)
    for size in (1, 7, 100, 1023, 4096):
        chunks = [text[i : i + size] for i in range(0, len(text), size)]
        assert "".join(r.redact_stream(chunks)) == whole


# round 3: structural rules (judged without word-likeness)
import pytest as _pytest  # noqa: E402

from safestream_redactor import Redactor as _Redactor  # noqa: E402

_CODE = _Redactor(profile="code")


def _secrets(line: str) -> list[str]:
    return [d.text for d in _CODE.detect(line) if d.entity_type.value in ("secret", "api_key")]


@_pytest.mark.parametrize(
    "line",
    [
        '  private_key      = "%[3]s"',
        "    user = new_user(password: '', password_confirmation: '')",
        "          conn->bits.proxy_user_passwd = TRUE; /* enable it */",
        '                o.ClientSecret = "Test Secret";',
        "      if( eOnePass==ONEPASS_MULTI ){",
        "\t\tpass = [self proxyPassword];",
        "  secret: String! @isUnique",
        "\t\tAppSecret: appSecret,",
        "  Token::ILLEGAL,",
        "    this.token = symbol:clone();",
        "\tCREDUI_FLAGS_GENERIC_CREDENTIALS = 0x40000",
        '            "minipass": "^2.2.1"',
        'PDBADMINPASSWORD = "###ORACLE_PWD###"',
        "        $pass = 'asdf';",
        "    uri: https://example.org/v2?key=some_api_key",
        "PrivateKey=ALICE_cf_sect163r1",
        "PublicKey=SECP384R1_RFC5903-PUBLIC",
    ],
)
def test_round3_code_constructs_dropped(line: str) -> None:
    assert _secrets(line) == []


@_pytest.mark.parametrize(
    "line",
    [
        'db_password = "Xq7#vR2!mK9pL4zT"',
        "client_secret: 9f8e7d6c5b4a39281706f5e4d3c2b1a0",
    ],
)
def test_round3_real_values_kept(line: str) -> None:
    assert _secrets(line)


@_pytest.mark.parametrize(
    "line",
    [
        "        $token = new ConcreteToken(['ROLE_FOO']);",
        '                        token=tokens["shodan"][0],',
        "dh_gen_retry#46dc1fb9 nonce:int128 server_nonce:int128 = Set_client_DH_params_answer;",
        "  // second pass: mark static roots.",
        "        $key = 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQD9K+ebJRMN10kGanhi6kDz6EYFqZtt'",
        "<p><%= link_to 'Unlock', unlock_url(@resource, unlock_token: @token) %></p>",
        " s pass=$$MD5(input)",
        "      client-secret: test1234",
        "redirect_uri#token=xxxx-xxxx-xxxx-xxxx",
        '  GITHUB_AUTH_TOKEN: "-your-auth-token-here-"',
        "    check_token: /decode",
        "\t*token = yaml_token_t{",
    ],
)
def test_round4_code_constructs_dropped(line: str) -> None:
    assert _secrets(line) == []


def test_round4_url_placeholder_password_dropped() -> None:
    hits = [d for d in _CODE.detect("url: 'postgresql://user:password@host:5432/db'")]
    assert not [d for d in hits if d.entity_type.value == "url_credentials"]
    real = _CODE.detect('db = "postgres://app:Xq7vR2mK9pL4@db:5432/x"')
    assert [d for d in real if d.entity_type.value == "url_credentials"]
