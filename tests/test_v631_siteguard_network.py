"""v6.3.1 regression: SiteGuard crash + Network Doctor honesty.

Zohaib 2027-01-02: typing thehaxornews.com in SiteGuard and clicking
check closed the whole tool. Root cause: _run_background connected a
plain closure to the worker signal; closures have no QObject receiver,
so Qt ran the result handler in the worker thread, where touching
widgets aborts on Windows. Also Network Doctor repeated multicast ARP
rows and warned on firewall-blocked ports (445 SMB-In disabled).
"""
import os
import threading
import unittest
from pathlib import Path

from shellhunt.suite import (network_doctor, network_report_text,
                             parse_arp_table, siteguard_alert_text,
                             siteguard_check)

ROOT = Path(__file__).resolve().parents[1]
ARP = """
Interface: 192.168.1.5 --- 0x6
  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic
  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic
  224.0.0.22            01-00-5e-00-00-16     static
  224.0.0.251           01-00-5e-00-00-fb     static
  239.255.255.250       01-00-5e-7f-ff-fa     static
  224.0.0.22            01-00-5e-00-00-16     static
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
Interface: 192.168.149.1 --- 0x9
  224.0.0.22            01-00-5e-00-00-16     static
  192.168.149.134       00-0c-29-11-22-33     dynamic
"""


class NetworkDoctorHonesty(unittest.TestCase):
    def test_arp_dedupes_and_drops_multicast(self):
        devices = parse_arp_table(ARP)
        self.assertEqual([d["ip"] for d in devices],
                         ["192.168.1.1", "192.168.149.134"])

    def test_firewall_blocked_port_is_safe_not_risky(self):
        result = network_doctor(
            arp_text=ARP, port_probe=lambda p: p in (135, 445),
            dns_probe=lambda h: "93.184.216.34",
            firewall_probe=lambda p: False)
        text = network_report_text(result)
        self.assertIn("firewall-blocked, safe", text)
        self.assertIn("safe, no action needed", text)
        self.assertNotIn("Risky service open", text)
        self.assertNotIn("224.0.0", text)

    def test_firewall_allowed_port_still_warns(self):
        result = network_doctor(
            arp_text="", port_probe=lambda p: p == 445,
            dns_probe=lambda h: "93.184.216.34",
            firewall_probe=lambda p: True)
        self.assertIn("allowed through the firewall",
                      network_report_text(result))

    def test_unknown_firewall_still_warns(self):
        result = network_doctor(
            arp_text="", port_probe=lambda p: p == 445,
            dns_probe=lambda h: "93.184.216.34",
            firewall_probe=lambda p: (_ for _ in ()).throw(OSError()))
        self.assertIn("firewall state could not be checked",
                      network_report_text(result))


class SiteGuardFlow(unittest.TestCase):
    def test_bare_domain_check_never_raises(self):
        result = siteguard_check(
            "thehaxornews.com", fetch=lambda u: 200,
            ssl_check=lambda h: (None, 90),
            domain_check=lambda h: None)
        self.assertTrue(result["up"])
        self.assertIn("thehaxornews.com", siteguard_alert_text(result))

    def test_gui_callback_receiver_wiring(self):
        gui = (ROOT / "shellhunt_gui.py").read_text(encoding="utf-8")
        self.assertIn("class _CallbackReceiver", gui)
        self.assertIn("worker.finished.connect(receiver.deliver)", gui)
        self.assertNotIn("worker.finished.connect(on_done)", gui)

    def test_callback_runs_on_gui_thread(self):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        try:
            from PySide6.QtCore import QThread, QTimer
            from PySide6.QtWidgets import QApplication, QLabel
        except ImportError:
            self.skipTest("PySide6 not installed")
        import shellhunt_gui as gui
        app = QApplication.instance() or QApplication([])
        label = QLabel("before")
        main_tid = threading.get_ident()
        seen = {}

        def done(text):
            seen["tid"] = threading.get_ident()
            label.setText(text)

        thread = QThread()
        worker = gui._FuncWorker(lambda: "SiteGuard result")
        worker.moveToThread(thread)
        receiver = gui._CallbackReceiver(done)
        thread.started.connect(worker.run)
        worker.finished.connect(receiver.deliver)
        worker.finished.connect(thread.quit)
        thread.start()
        QTimer.singleShot(4000, app.quit)
        app.exec()
        self.assertEqual(seen.get("tid"), main_tid)
        self.assertEqual(label.text(), "SiteGuard result")


if __name__ == "__main__":
    unittest.main()
