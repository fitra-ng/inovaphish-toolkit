import unittest

from inovaphish_toolkit import analyze, is_indonesian


class DetectorTest(unittest.TestCase):
    def test_classic_bank_phishing_scores_high(self):
        text = (
            "BCA: Akun anda akan diblokir hari ini juga. Segera verifikasi "
            "akun anda dan masukkan kode OTP di https://bit.ly/contoh-palsu"
        )
        result = analyze(text)
        self.assertEqual(result.label, "phishing")
        self.assertGreaterEqual(result.score, 70)
        codes = {s.code for s in result.signals}
        self.assertIn("otp_credential", codes)
        self.assertIn("short_url", codes)
        self.assertIn("sender_mismatch", codes)

    def test_legitimate_message_scores_low(self):
        text = (
            "Terima kasih, pembayaran tagihan bulan ini sudah kami terima. "
            "Detail transaksi dapat dilihat pada aplikasi resmi."
        )
        result = analyze(text)
        self.assertEqual(result.label, "legitimate")
        self.assertLess(result.score, 40)

    def test_code_mixed_phishing_is_detected(self):
        # Indonesian-English code-mixing must not slip past the signals.
        text = (
            "Urgent: akun anda will be blocked. Please verify akun dan "
            "enter OTP sekarang juga, klik link ini https://s.id/contoh"
        )
        result = analyze(text)
        self.assertIn(result.label, {"suspicious", "phishing"})
        codes = {s.code for s in result.signals}
        self.assertIn("otp_credential", codes)
        self.assertIn("time_pressure", codes)

    def test_official_domain_is_not_sender_mismatch(self):
        text = "Info BCA: jadwal layanan tersedia di https://www.bca.co.id/info"
        codes = {s.code for s in analyze(text).signals}
        self.assertNotIn("sender_mismatch", codes)

    def test_prize_scam(self):
        text = (
            "Selamat anda menang undian! Klaim hadiah gratis sekarang juga, "
            "unduh aplikasi di https://hadiah-contoh.xyz/klaim"
        )
        result = analyze(text)
        self.assertEqual(result.label, "phishing")

    def test_is_indonesian(self):
        self.assertTrue(is_indonesian("Silakan periksa akun anda sekarang"))
        self.assertFalse(is_indonesian("Please review your monthly statement today"))


if __name__ == "__main__":
    unittest.main()
