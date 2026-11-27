import unittest

from demo.make_fixture import build_movie, build_rom
from timing_sweep import confirm, intervals, move_hold, picks


class TestTimingSweep(unittest.TestCase):
    def test_fixture_format(self) -> None:
        self.assertEqual(build_rom()[:6], b"NES\x1a\x01\x00")
        self.assertEqual(len(build_rom()), 16400)
        movie = build_movie().splitlines()
        self.assertTrue(movie[0].startswith("LogKey:"))
        self.assertEqual(len(movie), 91)

    def test_preserves_header_and_other_control(self) -> None:
        movie = ["Platform NES", "|..|", "|AR|", "|A.|", "|.R|", "|..|"]
        self.assertEqual(move_hold(movie, 1, 1, 2, 1),
                         ["Platform NES", "|..|", "|.R|", "|A.|", "|AR|", "|..|"])
        self.assertEqual(move_hold(movie, 1, 1, 2, 0), movie)

    def test_rejects_other_press_or_boundary(self) -> None:
        with self.assertRaisesRegex(ValueError, "not isolated"):
            move_hold(["|A|", "|.|", "|A|", "|.|"], 1, 2, 1, -1)
        with self.assertRaisesRegex(ValueError, "outside"):
            move_hold(["|A|", "|.|"], 1, 0, 1, -1)
        with self.assertRaisesRegex(ValueError, "digital column"):
            move_hold(["|A|", "|.|"], 2, 0, 1, 0)

    def test_keeps_gaps_and_distinguishes_speed_from_tolerance(self) -> None:
        self.assertEqual(intervals([3, -2, 1, 2, -2, 5]), [(-2, -2), (1, 3), (5, 5)])
        self.assertEqual(picks({-2: 48, 0: 65, 1: 57, 2: 56, 3: 58, 4: None, 5: 58}, 65),
                         {"fastest": (-2, -2), "most_forgiving": (1, 3)})
        self.assertEqual(picks({-1: None, 0: 65, 1: 66}, 65), {})

    def test_replay_drift_is_an_error(self) -> None:
        confirm(5, [5, 5], "baseline")
        with self.assertRaisesRegex(ValueError, "trial 2"):
            confirm(5, [5, None], "baseline")
