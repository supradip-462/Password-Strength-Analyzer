# test_analyzer.py
# Unit tests for the Password Strength Analyzer
# Covers: weak/strong detection, suggestions, DB reuse policy
# Run: python -m unittest test_analyzer.py
# Supradip Bhattacharjee | THX-JUL2726-337

import unittest
import analyzer
import database


class TestAnalyzer(unittest.TestCase):

    def test_weak_password(self):
        """common password like 123456 should score very low and flag as leaked"""
        r = analyzer.analyze("123456")
        self.assertLess(r["score"], 30)
        self.assertTrue(r["is_leaked"])
        self.assertFalse(r["is_unique"])
        self.assertEqual(r["rating"], "Very Weak")

    def test_strong_password(self):
        """a long password with all character types should score high"""
        r = analyzer.analyze("Th1ranex@Secure#2026!")
        self.assertGreaterEqual(r["score"], 75)
        self.assertFalse(r["is_leaked"])
        self.assertTrue(r["is_unique"])
        self.assertIn(r["rating"], ["Strong", "Very Strong"])
        self.assertGreater(r["entropy"], 60)

    def test_suggestions_returned(self):
        """should always return at least 2 suggestions"""
        suggestions = analyzer.suggest_passwords("weakpass")
        self.assertGreaterEqual(len(suggestions), 2)
        for s in suggestions:
            self.assertIn("password", s)
            self.assertIn("entropy", s)
            self.assertGreater(s["entropy"], 40)

    def test_entropy_calculation(self):
        """longer + more character types = higher entropy"""
        short = analyzer.calculate_entropy("abc")
        long_complex = analyzer.calculate_entropy("Abc123!@#Xyz456$%^")
        self.assertGreater(long_complex, short)


class TestDatabase(unittest.TestCase):

    TEST_USER = "test_intern_123"

    def setUp(self):
        # always start fresh
        database.clear_user(self.TEST_USER)

    def tearDown(self):
        database.clear_user(self.TEST_USER)

    def test_first_save_succeeds(self):
        """new password should save without issues"""
        ok, msg = database.save_password(self.TEST_USER, "UniquePass#2026!")
        self.assertTrue(ok, msg)

    def test_reuse_blocked(self):
        """using the same password twice should be blocked"""
        database.save_password(self.TEST_USER, "UniquePass#2026!")
        ok, msg = database.save_password(self.TEST_USER, "UniquePass#2026!")
        self.assertFalse(ok)
        self.assertIn("used recently", msg)

    def test_new_password_allowed(self):
        """a different password after the first one should go through fine"""
        database.save_password(self.TEST_USER, "UniquePass#2026!")
        ok, msg = database.save_password(self.TEST_USER, "FreshPassword@777!")
        self.assertTrue(ok, msg)

    def test_history_count_increments(self):
        """history count should go up with each new save"""
        database.save_password(self.TEST_USER, "PassOne@2026!")
        database.save_password(self.TEST_USER, "PassTwo@2026!")
        count = database.get_history_count(self.TEST_USER)
        self.assertEqual(count, 2)


if __name__ == "__main__":
    unittest.main()
