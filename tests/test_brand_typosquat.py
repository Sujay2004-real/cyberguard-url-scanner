import unittest

from scanner import analyze_url

BRAND_CODES = {
    "homoglyph_typosquat",
    "brand_subdomain_impersonation",
    "brand_in_hyphenated_label",
    "brand_typosquat",
}


def brand_codes(host):
    result = analyze_url(f"https://{host}/")
    return [f["code"] for f in result.findings if f["code"] in BRAND_CODES]


class HyphenatedBrandTests(unittest.TestCase):
    def test_disguised_brand_beside_other_words(self):
        for host in (
            "paypa1-login.example",
            "secure-paypa1.example",
            "my-paypa1-account.example",
            "login.paypa1-secure.example",
            "0ffice-login.example",
            "we11s-farg0-login.example",
        ):
            with self.subTest(host=host):
                self.assertEqual(brand_codes(host), ["homoglyph_typosquat"])

    def test_reported_url_is_likely_malicious(self):
        result = analyze_url("http://paypa1-login.example/verify?acct=1")
        self.assertEqual(result.verdict, "likely_malicious")

    def test_real_brand_name_on_another_domain_is_suspicious(self):
        for host in ("paypal-login.example", "wells-fargo-login.example"):
            with self.subTest(host=host):
                self.assertEqual(brand_codes(host), ["brand_in_hyphenated_label"])
                self.assertEqual(analyze_url(f"https://{host}/").verdict, "suspicious")

    def test_misspelled_brand_beside_other_words(self):
        self.assertEqual(brand_codes("paypol-login.example"), ["brand_typosquat"])

    def test_brands_own_domains_are_not_flagged(self):
        for host in ("paypal-login.paypal.com", "www.paypal.com", "my-paypa1.paypal.com", "www.google-analytics.com"):
            with self.subTest(host=host):
                self.assertEqual(brand_codes(host), [])

    def test_owned_domain_must_be_the_real_ending(self):
        self.assertEqual(brand_codes("google-analytics.com.evil.example"), ["brand_in_hyphenated_label"])

    def test_everyday_words_are_not_flagged(self):
        for host in (
            "office-chairs.example",
            "live-music.example",
            "apple-pie-recipes.example",
            "meta-analysis.example",
            "steeple-chase.example",
            "pin-stripe.example",
            "covid-19.example",
            "web-3-design.example",
            "xn--paypa1-login.example",
        ):
            with self.subTest(host=host):
                self.assertEqual(brand_codes(host), [])

    def test_unhyphenated_labels_still_work(self):
        self.assertEqual(brand_codes("paypa1.example"), ["homoglyph_typosquat"])
        self.assertEqual(brand_codes("paypal.evil.example"), ["brand_subdomain_impersonation"])


if __name__ == "__main__":
    unittest.main()
