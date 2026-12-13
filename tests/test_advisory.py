import json
import unittest

from cip import advisory
from cip.config import ROOT


def ev(**kw):
    c = {"human_types": [], "incident_types": [], "services": [], "verification": "언론 보도",
         "importance": "일반", "korea": False, "source_count": 1}
    c.update(kw)
    return c


class LevelTests(unittest.TestCase):
    def test_levels(self):
        lv = lambda **kw: advisory.level_for(ev(**kw))[0]
        self.assertEqual(lv(human_types=["messenger"], importance="주요", verification="관계기관 공지", korea=True),
                         "Security Warning")
        self.assertEqual(lv(human_types=["phishing"], importance="주요"), "Security Advisory")
        self.assertEqual(lv(human_types=["phishing"], source_count=2), "Security Advisory")
        self.assertEqual(lv(human_types=["phishing"]), "Security Awareness")
        self.assertEqual(lv(incident_types=["data_breach"], services=["쇼핑몰"], korea=True, importance="주요"),
                         "Security Advisory")
        self.assertEqual(lv(incident_types=["data_breach"], services=["Dropbox"]), "Monitoring")
        self.assertIsNone(advisory.level_for(ev(incident_types=["ransomware"], importance="주요")))

    def test_emergency_is_never_automatic(self):
        worst = ev(human_types=["messenger", "smishing"], incident_types=["data_breach"], services=["KakaoTalk"],
                   importance="주요", verification="관계기관 공지", korea=True, source_count=9)
        self.assertNotEqual(advisory.level_for(worst)[0], "Emergency Alert")

    def test_playbook_selection(self):
        pb = advisory.load_playbooks()
        self.assertEqual(advisory.playbooks_for(ev(human_types=["messenger", "account_takeover", "phishing"]), pb),
                         ["messenger", "email_phishing"])                    # de-duplicated, order kept
        # credential theft in a people-attack does not add the breach playbook; a real breach does
        self.assertEqual(advisory.playbooks_for(ev(human_types=["phishing"], incident_types=["credential"],
                                                   services=["Telegram"]), pb), ["email_phishing"])
        self.assertEqual(advisory.playbooks_for(ev(incident_types=["data_breach"], services=["은행"]), pb),
                         ["service_breach"])


class PlaybookFileTests(unittest.TestCase):
    def test_every_human_type_has_a_complete_playbook(self):
        pb = advisory.load_playbooks()
        tax = json.loads((ROOT / "config" / "intel_taxonomy.json").read_text(encoding="utf-8"))
        self.assertEqual(set(tax["human_types"]) - set(pb["map"]), set())
        need = ["label", "traits", "cautions", "do", "dont", "stages", "spread", "it", "faq"]
        for key, p in pb["playbooks"].items():
            for f in need:
                self.assertTrue(p.get(f), f"{key}.{f} empty")
        self.assertEqual(list(pb["levels"]), advisory.LEVEL_ORDER)

    def test_no_invented_company_contacts(self):
        # The templates must not carry a company name, e-mail address or internal phone number;
        # those come only from the user's settings. Public emergency numbers (112/118/1332) are allowed.
        import re
        text = (ROOT / "config" / "advisory_playbooks.json").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", text))
        self.assertEqual(set(re.findall(r"\b\d{3,4}(?:-\d{3,4}){1,2}\b", text)), set())


if __name__ == "__main__":
    unittest.main()
