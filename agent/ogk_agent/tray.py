from __future__ import annotations

import logging
import os
import re
import threading
import tkinter as tk
from tkinter import messagebox, simpledialog, ttk

import pystray
from PIL import Image, ImageDraw
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .client import AgentAPI
from .coordinator import AgentCoordinator
from .runtime import AgentRuntime, AgentSnapshot
from .secrets import DPAPIProtector
from .settings import AgentSettings
from .store import AgentStore
from .windows_platform import WindowsPlatformError

logger = logging.getLogger(__name__)


class AgentTrayApp:
    def __init__(self, root: tk.Tk):
        if os.name != "nt":
            raise WindowsPlatformError("the child-facing OGK application runs on Windows")
        self.root = root
        self.root.title("OGK — Đồng hành sử dụng máy tính")
        self.root.geometry("520x360")
        self.root.minsize(460, 340)
        self.root.configure(bg="#f4f7fb")
        self.root.protocol("WM_DELETE_WINDOW", self._hide_or_keep_locked)
        self.runtime: AgentRuntime | None = None
        self.icon: pystray.Icon | None = None
        self._locked = False
        self._snapshot = AgentSnapshot()
        self._build_ui()
        self.root.after(250, self._start)
        self.root.after(1500, self._keep_lock_visible)

    def _build_ui(self) -> None:
        outer = ttk.Frame(self.root, padding=22)
        outer.pack(fill="both", expand=True)
        ttk.Label(outer, text="OGK", font=("Segoe UI", 22, "bold")).pack(anchor="w")
        ttk.Label(
            outer,
            text="Công cụ đồng hành, không phải phần mềm theo dõi lén",
            font=("Segoe UI", 10),
        ).pack(anchor="w", pady=(0, 18))

        self.status_var = tk.StringVar(value="Đang khởi động…")
        self.time_var = tk.StringVar(value="Đang tải chính sách")
        self.activity_var = tk.StringVar(value="Trạng thái: chưa xác định")
        ttk.Label(outer, textvariable=self.status_var, wraplength=460).pack(anchor="w", pady=4)
        ttk.Label(outer, textvariable=self.time_var, font=("Segoe UI", 15, "bold")).pack(anchor="w", pady=8)
        ttk.Label(outer, textvariable=self.activity_var).pack(anchor="w", pady=(0, 12))

        self.reason_var = tk.StringVar(value="")
        self.reason_label = ttk.Label(outer, textvariable=self.reason_var, wraplength=460)
        self.reason_label.pack(anchor="w", pady=5)

        actions = ttk.Frame(outer)
        actions.pack(fill="x", pady=16)
        self.request_button = ttk.Button(actions, text="Xin thêm giờ", command=self._request_more_time)
        self.request_button.pack(side="left", padx=(0, 8))
        self.shutdown_button = ttk.Button(
            actions,
            text="Tắt máy an toàn…",
            command=self._confirm_shutdown,
        )
        self.shutdown_button.pack(side="left")
        ttk.Label(
            outer,
            text="Em có thể xem trạng thái ở đây. Khi bị giới hạn, em vẫn có thể gửi yêu cầu hoặc tắt máy.",
            wraplength=460,
        ).pack(anchor="w", side="bottom")

    def _start(self) -> None:
        try:
            settings = AgentSettings.from_environment()
            store = AgentStore(
                settings.database_path,
                DPAPIProtector(),
                allow_current_user=True,
            )
            api = AgentAPI(
                settings.api_base_url,
                certificate_pins=settings.certificate_pins,
                verify=settings.tls_verify,
            )
            coordinator = AgentCoordinator(
                api,
                store,
                Ed25519PublicKey.from_public_bytes(settings.policy_public_key),
            )
            self.runtime = AgentRuntime(
                coordinator,
                store,
                on_update=self._schedule_snapshot,
                on_quota_warning=self._schedule_quota_warning,
                on_blocked_app=self._schedule_block_notice,
            )
            self._start_tray_icon()
            if not store.get_secret("refresh_token"):
                self._ask_pairing_code()
            self.runtime.start()
        except Exception as exc:
            logger.exception("Could not start OGK child application")
            messagebox.showerror(
                "OGK chưa khởi động được",
                f"Không thể khởi động ứng dụng OGK.\n\n{exc}\n\nHãy nhờ phụ huynh kiểm tra cấu hình.",
            )
            self.status_var.set("Chưa khởi động — cần phụ huynh kiểm tra cấu hình.")

    def _ask_pairing_code(self) -> None:
        code = simpledialog.askstring(
            "Ghép đôi OGK",
            "Nhập mã ghép đôi do phụ huynh tạo. Mã hết hạn sau 10 phút.",
            parent=self.root,
        )
        if code is None:
            self.status_var.set("Chưa ghép đôi. Hãy mở mục OGK trên khay hệ thống để tiếp tục.")
            return
        code = code.strip().upper()
        if not re.fullmatch(r"[A-Z0-9]{8}", code):
            messagebox.showerror("Mã không hợp lệ", "Mã ghép đôi phải gồm 8 ký tự chữ hoặc số.")
            self.root.after(100, self._ask_pairing_code)
            return
        self.status_var.set("Đang ghép đôi thiết bị…")

        def enroll():
            try:
                self.runtime.coordinator.enroll(code)
                self.root.after(0, lambda: self.status_var.set("Đã ghép đôi với phụ huynh."))
            except Exception:
                logger.exception("Device enrollment failed")
                self.root.after(
                    0,
                    lambda: messagebox.showerror(
                        "Ghép đôi chưa thành công",
                        "Không ghép đôi được. Kiểm tra mã còn hạn, kết nối mạng và thử lại.",
                    ),
                )
                self.root.after(100, self._ask_pairing_code)

        threading.Thread(target=enroll, name="OGK-Enrollment", daemon=True).start()

    def _start_tray_icon(self) -> None:
        image = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
        draw = ImageDraw.Draw(image)
        draw.rounded_rectangle((5, 5, 59, 59), radius=15, fill="#2563eb")
        draw.text((17, 13), "OG", fill="white", stroke_width=0)
        menu = pystray.Menu(
            pystray.MenuItem("Mở OGK — xem trạng thái", lambda: self.root.after(0, self._show)),
            pystray.MenuItem("Xin thêm giờ", lambda: self.root.after(0, self._request_more_time)),
            pystray.MenuItem("Tắt máy an toàn…", lambda: self.root.after(0, self._confirm_shutdown)),
        )
        self.icon = pystray.Icon("OGK", image, "OGK — đang đồng hành", menu)
        threading.Thread(target=self.icon.run, name="OGK-Tray-Icon", daemon=True).start()

    def _schedule_snapshot(self, snapshot: AgentSnapshot) -> None:
        self.root.after(0, lambda: self._update_snapshot(snapshot))

    def _update_snapshot(self, snapshot: AgentSnapshot) -> None:
        self._snapshot = snapshot
        self._locked = snapshot.locked
        self.status_var.set(snapshot.message)
        if snapshot.remaining_sec is None:
            self.time_var.set("Thời gian còn lại: chưa có chính sách")
        elif snapshot.grace_remaining_sec:
            self.time_var.set(f"Thời gian lưu bài: {snapshot.grace_remaining_sec} giây")
        else:
            minutes, seconds = divmod(snapshot.remaining_sec, 60)
            self.time_var.set(f"Thời gian còn lại: {minutes} phút {seconds:02d} giây")
        self.activity_var.set(
            f"Trạng thái agent: {snapshot.status} · "
            f"{'đang sử dụng' if snapshot.active else 'không tính thời gian'} · "
            f"policy v{snapshot.policy_version}"
        )
        if snapshot.locked:
            self.reason_var.set(snapshot.message)
            self.root.attributes("-topmost", True)
            self.root.attributes("-fullscreen", True)
            self.root.deiconify()
            self.root.lift()
        else:
            self.reason_var.set("")
            self.root.attributes("-fullscreen", False)
            self.root.attributes("-topmost", False)

    def _schedule_block_notice(self, process_name: str) -> None:
        self.root.after(
            0,
            lambda: messagebox.showinfo(
                "Ứng dụng bị giới hạn",
                f"{process_name} không được phép theo chính sách của gia đình.\n"
                "Nếu em cần ứng dụng này để học, hãy trao đổi với phụ huynh.",
                parent=self.root,
            ),
        )

    def _schedule_quota_warning(self, seconds_remaining: int) -> None:
        minutes = seconds_remaining // 60
        self.root.after(
            0,
            lambda: messagebox.showinfo(
                "Sắp hết thời gian",
                f"Em còn khoảng {minutes} phút. Hãy lưu bài và chuẩn bị nghỉ nhé.",
                parent=self.root,
            ),
        )

    def _request_more_time(self) -> None:
        if not self.runtime:
            messagebox.showinfo("OGK", "Agent chưa sẵn sàng.")
            return
        self.runtime.request_more_time()
        self.status_var.set("Đang gửi yêu cầu thêm giờ cho phụ huynh…")

    def _confirm_shutdown(self) -> None:
        if not messagebox.askyesno(
            "Tắt máy an toàn",
            "OGK sẽ yêu cầu Windows tắt máy theo cách bình thường. "
            "Hãy lưu bài trước; Windows có thể báo nếu ứng dụng khác chưa lưu.\n\nTiếp tục?",
            parent=self.root,
        ):
            return
        if self.runtime:
            self.runtime.request_shutdown()
        self.status_var.set("Đã yêu cầu Windows tắt máy bình thường. Hãy lưu công việc nếu Windows nhắc.")

    def _hide_or_keep_locked(self) -> None:
        if self._locked:
            self.root.lift()
            return
        self.root.withdraw()

    def _show(self) -> None:
        self.root.deiconify()
        self.root.lift()

    def _keep_lock_visible(self) -> None:
        if self._locked:
            self.root.deiconify()
            self.root.lift()
        self.root.after(250, self._keep_lock_visible)


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    root = tk.Tk()
    AgentTrayApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
