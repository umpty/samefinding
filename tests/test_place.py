import pytest

from samefinding.limits import Limits
from samefinding.place import Place, parse_place

LIMITS = Limits()


def origin(raw: str) -> tuple[str | None, int | None, str | None]:
    place = parse_place(raw, LIMITS)
    return (place.scheme, place.port, place.host)


def test_default_port_and_trailing_slash_are_the_same_place() -> None:
    assert (
        parse_place("https://a.test", LIMITS).text()
        == parse_place("https://A.test:443/", LIMITS).text()
    )
    assert origin("https://a.test") == origin("https://a.test:443/")


def test_other_port_and_other_scheme_are_other_places() -> None:
    assert origin("https://a.test") != origin("https://a.test:8443")
    assert origin("https://a.test") != origin("http://a.test")


def test_address_and_name_are_not_equal_by_themselves() -> None:
    assert parse_place("203.0.113.4:443", LIMITS).host != parse_place("https://a.test", LIMITS).host


def test_host_without_scheme_has_no_scheme_and_keeps_the_port() -> None:
    assert origin("shop.test:8443") == (None, 8443, "shop.test")


def test_user_info_fragment_and_query_values_are_dropped() -> None:
    place = parse_place("https://user:secret@a.test/x?token=abc&b=2#frag", LIMITS)
    assert place.text() == "https://a.test/x?b&token"
    assert place.query_names == ("b", "token")
    assert "secret" not in repr(place)
    assert "abc" not in repr(place)


def test_percent_encoding_of_plain_letters_is_normalised() -> None:
    assert parse_place("https://a.test/%61b%2Fc", LIMITS).path == "/ab%2Fc"


def test_dot_segments_are_kept_apart() -> None:
    assert (
        parse_place("https://a.test/a/../b", LIMITS).path
        != parse_place("https://a.test/b", LIMITS).path
    )


def test_ipv6_and_trailing_dot() -> None:
    assert parse_place("https://[2001:DB8::1]:8443/", LIMITS).host == "2001:db8::1"
    assert parse_place("https://a.test./", LIMITS).host == "a.test"


def test_internationalised_name_becomes_ascii() -> None:
    assert parse_place("https://bücher.test/", LIMITS).host == "xn--bcher-kva.test"


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "https://",
        "https://a.test:99999",
        "https://a b.test",
        "a\x00b.test",
        "//",
        "x" * 5000,
    ],
)
def test_unusable_input_gives_no_place(raw: str) -> None:
    assert parse_place(raw, LIMITS) == Place()


def test_none_gives_no_place() -> None:
    assert parse_place(None, LIMITS) == Place()


def test_origin_text_for_an_address_and_a_default_port() -> None:
    assert parse_place("http://203.0.113.4:80/", LIMITS).origin_text() == "http://203.0.113.4"
    assert parse_place("https://[::1]:8443", LIMITS).origin_text() == "https://[::1]:8443"
    assert Place().origin_text() == "unknown place"
