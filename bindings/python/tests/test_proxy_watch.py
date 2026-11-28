import gc
import os
import platform
import select
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest

import proxy_watch

ENV = {
    "https_proxy": "http://user:pass@proxy.example:3128",
    "all_proxy": "socks5h://socks.example:1080",
    "no_proxy": "internal.example",
}

class ReadTest(unittest.TestCase):
    def test_steps_carry_the_proxy_url_and_its_socks_hint(self):
        snapshot = proxy_watch.read(env=ENV)
        route = snapshot.route("https://a.example/")
        self.assertEqual(route.kind, "steps")
        self.assertEqual(route.steps, ["http://user:pass@proxy.example:3128/"])
        self.assertIsNone(route.pac_url)
        self.assertEqual(snapshot.route("ftp://a.example/").steps, ["socks5h://socks.example:1080"])
        self.assertEqual(snapshot.route("https://internal.example/").steps, ["direct"])
        self.assertEqual(route.engine, "none")
        for pac in ["native", "quickjs", "auto"]:
            routed = snapshot.route("https://a.example/", pac=pac)
            self.assertEqual((routed.steps, routed.engine), (route.steps, "none"), pac)

    def test_a_route_compares_by_value_and_its_repr_masks_the_userinfo(self):
        snapshot = proxy_watch.read(env=ENV)
        route = snapshot.route("https://a.example/")
        self.assertEqual(route, snapshot.route("https://a.example/"))
        self.assertIn("http://***@proxy.example", repr(route))
        self.assertNotIn("user", repr(route))
        self.assertNotIn('"pass"', repr(snapshot))

    def test_a_route_repr_masks_the_userinfo_in_every_spelling(self):
        for userinfo in ["alice%3Ahunter2", "alice%253Ahunter2", "token"]:
            env = {"https_proxy": f"http://{userinfo}@proxy.example:3128"}
            route = proxy_watch.read(env=env, precedence="only").route("https://a.example/")
            self.assertEqual(route.steps, [f"http://{userinfo}@proxy.example:3128/"])
            self.assertIn("http://***@proxy.example", repr(route))
            self.assertNotIn(userinfo, repr(route))

    def test_to_dict_holds_the_configuration_with_its_password(self):
        snapshot = proxy_watch.read(env=ENV).to_dict()
        self.assertEqual(snapshot["effective"], "manual")
        self.assertEqual(snapshot["sources"][0]["effective"], "manual")
        manual = snapshot["sources"][0]["settings"]["manual"]
        self.assertEqual(manual["proxies"]["https"]["password"], "pass")
        self.assertEqual(manual["proxies"]["all"]["scheme"], "socks5h")
        self.assertEqual(manual["bypass"]["patterns"], ["internal.example"])

    def test_bypass_sends_what_it_lists_direct_and_refuses_an_entry_that_does_not_parse(self):
        snapshot = proxy_watch.read(env={"https_proxy": "http://proxy.example:3128"})
        steps = lambda url: snapshot.route(url, bypass=".corp.example,10.0.0.0/8").steps
        self.assertEqual(steps("https://api.corp.example/"), ["direct"])
        self.assertEqual(steps("https://10.1.2.3/"), ["direct"])
        self.assertEqual(steps("https://a.example/"), ["http://proxy.example:3128/"])
        with self.assertRaises(proxy_watch.ProxyWatchError) as raised:
            snapshot.route("https://a.example/", bypass="[::1")
        self.assertEqual(raised.exception.code, "ERR_INVALID_ARG_VALUE")

    def test_failures_carry_a_code(self):
        snapshot = proxy_watch.read(env={})
        with self.assertRaises(proxy_watch.ProxyWatchError) as raised:
            snapshot.route("not a url")
        self.assertEqual(raised.exception.code, "ERR_INVALID_URL")
        with self.assertRaises(proxy_watch.ProxyWatchError) as raised:
            proxy_watch.read(precedence="sideways")
        self.assertEqual(raised.exception.code, "ERR_INVALID_ARG_VALUE")

    def test_pac_options_with_nothing_to_run_them_or_out_of_range_are_refused(self):
        snapshot = proxy_watch.read(env={})
        script = "function FindProxyForURL(u, h) { return 'DIRECT'; }"
        refused = [
            lambda: snapshot.route("https://a.example/", pac="v8"),
            lambda: snapshot.route("https://a.example/", script=script),
            lambda: snapshot.route("https://a.example/", wpad=True),
            lambda: snapshot.route("https://a.example/", pac="quickjs", wpad=True),
            lambda: snapshot.route("https://a.example/", pac="quickjs", script=" " * ((1 << 20) + 1)),
            lambda: proxy_watch.PacPolicy(timeout=0),
            lambda: proxy_watch.PacPolicy(timeout=60.001),
            lambda: proxy_watch.PacPolicy(timeout=1e20),
            lambda: proxy_watch.PacPolicy(timeout=float("nan")),
            lambda: proxy_watch.PacPolicy(my_ip_address="corp.example"),
            lambda: proxy_watch.PacPolicy(utc_offset_seconds=-86_400),
        ]
        for index, call in enumerate(refused):
            with self.assertRaises(proxy_watch.ProxyWatchError, msg=index) as raised:
                call()
            self.assertEqual(raised.exception.code, "ERR_INVALID_ARG_VALUE", index)

    def test_a_utc_offset_past_32_bits_raises_overflow_error(self):
        with self.assertRaises(OverflowError):
            proxy_watch.PacPolicy(utc_offset_seconds=2**32)

    def test_a_timeout_too_long_is_named_as_given(self):
        for timeout, shown in ((60.0005, "60.0005"), (1e20, "100000000000000000000"), (1e300, "1e300")):
            with self.assertRaises(proxy_watch.ProxyWatchError, msg=shown) as raised:
                proxy_watch.PacPolicy(timeout=timeout)
            self.assertEqual(raised.exception.code, "ERR_INVALID_ARG_VALUE", shown)
            self.assertIn(f" {shown} ", str(raised.exception))

    def test_a_timeout_too_large_for_a_float_is_out_of_range(self):
        for timeout in (10**400, -(10**400)):
            with self.assertRaises(proxy_watch.ProxyWatchError, msg=timeout) as raised:
                proxy_watch.PacPolicy(timeout=timeout)
            self.assertEqual(raised.exception.code, "ERR_INVALID_ARG_VALUE")

    def test_an_omitted_env_is_os_environ(self):
        script = textwrap.dedent(
            """
            import os
            import proxy_watch
            os.putenv("https_proxy", "http://putenv.example:1")
            print(proxy_watch.read(precedence="only").route("https://a.example/").steps)
            os.environ["https_proxy"] = "http://environ.example:2"
            print(proxy_watch.read(precedence="only").route("https://a.example/").steps)
            """
        )
        env = {name: value for name, value in os.environ.items() if not name.lower().endswith("_proxy")}
        out = subprocess.run(
            [sys.executable, "-c", script], env=env, capture_output=True, text=True, timeout=30
        )
        self.assertEqual(out.stdout, "['direct']\n['http://environ.example:2/']\n", out.stderr)

    @unittest.skipIf(
        getattr(sys, "_is_gil_enabled", lambda: True)(), "the GIL keeps the writer back"
    )
    def test_reading_while_another_thread_writes_os_environ_does_not_crash(self):
        script = textwrap.dedent(
            """
            import os, threading, time
            import proxy_watch
            stop = threading.Event()
            def read():
                while not stop.is_set():
                    proxy_watch.read(precedence="before-system")
            def write(index):
                n = 0
                while not stop.is_set():
                    name = f"RACE_{index}_{n % 2000}"
                    os.environ[name] = "x" * (n % 64)
                    if n % 3 == 0:
                        del os.environ[name]
                    n += 1
            threads = [threading.Thread(target=read) for _ in range(8)]
            threads += [threading.Thread(target=write, args=(i,)) for i in range(4)]
            for thread in threads:
                thread.start()
            time.sleep(5)
            stop.set()
            for thread in threads:
                thread.join()
            print("done")
            """
        )
        out = subprocess.run(
            [sys.executable, "-c", script], capture_output=True, text=True, timeout=60
        )
        self.assertEqual((out.returncode, out.stdout), (0, "done\n"), out.stderr[-2000:])

    @unittest.skipUnless(
        sys.platform.startswith("linux") and platform.libc_ver()[0] == "glibc",
        "glibc's tzset",
    )
    def test_quickjs_takes_the_time_zone_of_the_import_until_tzset(self):
        script = textwrap.dedent(
            """
            import os
            import proxy_watch
            body = ("function FindProxyForURL(u, h) { var o = new Date().getTimezoneOffset();"
                    " return 'PROXY o' + (o < 0 ? 'm' + -o : o) + '.example:1'; }")
            snapshot = proxy_watch.read(precedence="only", auto_config={"script": body})
            os.environ["TZ"] = "JST-9"
            print(snapshot.route("http://a/", pac="quickjs").steps)
            import time
            time.tzset()
            print(snapshot.route("http://a/", pac="quickjs").steps)
            """
        )
        env = dict(os.environ, TZ="UTC0")
        out = subprocess.run(
            [sys.executable, "-c", script], env=env, capture_output=True, text=True, timeout=30
        )
        self.assertEqual(
            out.stdout, "['http://o0.example:1/']\n['http://om540.example:1/']\n", out.stderr
        )

    def test_an_os_environ_that_always_raises_keyerror_ends_in_it(self):
        script = textwrap.dedent(
            """
            import os
            import proxy_watch
            # Not a `dict`: `dict()` copies a subclass's own items without calling these.
            class Gone:
                def keys(self):
                    return ["GONE"]
                def __getitem__(self, name):
                    raise KeyError(name)
            os.environ = Gone()
            try:
                proxy_watch.read(precedence="before-system")
            except KeyError as error:
                print("KeyError", error)
            """
        )
        out = subprocess.run(
            [sys.executable, "-c", script], capture_output=True, text=True, timeout=30
        )
        self.assertEqual(out.stdout, "KeyError 'GONE'\n", out.stderr)

    def test_an_entry_that_is_not_utf8_fails_nothing(self):
        env = {
            "JUNK": "\udcff\udcfe",
            "\udcffname": "http://never.example:1",
            "https_proxy": "http://proxy.example:3128",
        }
        route = proxy_watch.read(env=env).route("https://a.example/")
        self.assertEqual(route.steps, ["http://proxy.example:3128/"])
        proxy_watch.watch(lambda err, snapshot: None, env=env).close()
        held = proxy_watch.read(env={"https_proxy": "http://pro\udcffxy.example:1"}, precedence="only")
        rejected = held.diagnostics().rejected
        self.assertEqual(len(rejected), 1, rejected)
        self.assertEqual(rejected[0].key, "https_proxy")

    def test_diagnostics_list_a_dropped_value_without_its_password(self):
        env = {"https_proxy": "http://user:hunter2@proxy.example:99999"}
        snapshot = proxy_watch.read(env=env)
        rejected = snapshot.diagnostics().rejected
        self.assertEqual(len(rejected), 1, rejected)
        first = rejected[0]
        self.assertIsInstance(first, proxy_watch.Rejected)
        self.assertEqual(
            (first.kind, first.source, first.key),
            ("invalid-proxy-endpoint", "environment-variable", "https_proxy"),
        )
        self.assertIn("proxy.example:99999", first.value)
        self.assertNotIn("hunter2", first.value)
        self.assertNotIn("hunter2", repr(rejected))
        self.assertEqual(
            snapshot.to_dict()["rejected"],
            [{"kind": first.kind, "source": first.source, "key": first.key, "value": first.value}],
        )
        self.assertEqual(hash(first), hash(proxy_watch.read(env=env).diagnostics().rejected[0]))
        self.assertEqual(proxy_watch.read(env=ENV).diagnostics().rejected, [])

    def test_diagnostics_name_the_environment_as_a_source(self):
        diagnostics = proxy_watch.read(env=ENV).diagnostics()
        self.assertIsInstance(diagnostics.os_readable, bool)
        self.assertEqual(diagnostics.sources[0], "env")
        ignored = proxy_watch.read(env=ENV, precedence="ignore").diagnostics()
        self.assertNotIn("env", ignored.sources)

    def test_only_answers_from_env_alone_with_no_os_source(self):
        env = {"https_proxy": "http://p.example:3128", "no_proxy": "<local>,.corp.example"}
        snapshot = proxy_watch.read(env=env, precedence="only")
        self.assertEqual(snapshot.route("https://a.example/").steps, ["http://p.example:3128/"])
        for url in ["https://intranet/", "https://x.corp.example/", "https://localhost/"]:
            self.assertEqual(snapshot.route(url).steps, ["direct"], url)
        diagnostics = snapshot.diagnostics()
        self.assertFalse(diagnostics.os_readable)
        self.assertEqual(diagnostics.sources, ["env"])
        broken = proxy_watch.read(env={"https_proxy": "http://[bad"}, precedence="only")
        with self.assertRaises(proxy_watch.ProxyWatchError) as raised:
            broken.route("https://a.example/")
        self.assertEqual(raised.exception.code, "ERR_PROXY_ENTRY_UNUSABLE")

    def test_auto_config_under_only_is_the_callers_pac_configuration(self):
        script = 'function FindProxyForURL(url, host) { return "PROXY pac.example:8080"; }'
        inline = proxy_watch.read(precedence="only", auto_config={"script": script})
        route = inline.route("https://a.example/")
        self.assertEqual((route.kind, route.script, route.engine), ("pac-inline", script, "none"))
        self.assertEqual(inline.diagnostics().sources, ["caller"])
        quickjs = inline.route("https://a.example/", pac="quickjs")
        self.assertEqual((quickjs.steps, quickjs.engine), (["http://pac.example:8080/"], "quickjs"))
        url = "http://wpad.example/proxy.pac"
        from_url = proxy_watch.read(precedence="only", auto_config={"url": url}).route("https://a.example/")
        self.assertEqual((from_url.kind, from_url.pac_url), ("pac", url))

    def test_auto_config_is_refused_outside_only_beside_env_and_when_malformed(self):
        script = "function FindProxyForURL() { return 'DIRECT'; }"
        refused = [
            (dict(auto_config={"script": script}), "ERR_INVALID_ARG_VALUE"),
            (dict(precedence="ignore", auto_config={"script": script}), "ERR_INVALID_ARG_VALUE"),
            (dict(precedence="only", env={}, auto_config={"script": script}), "ERR_INVALID_ARG_VALUE"),
            (dict(precedence="only", auto_config={}), "ERR_INVALID_ARG_VALUE"),
            (dict(precedence="only", auto_config={"script": script, "url": "http://w.example/p"}), "ERR_INVALID_ARG_VALUE"),
            (dict(precedence="only", auto_config={"script": 5}), "ERR_INVALID_ARG_VALUE"),
            (dict(precedence="only", auto_config="http://w.example/p"), "ERR_INVALID_ARG_VALUE"),
            (dict(precedence="only", auto_config={"url": "not a url"}), "ERR_INVALID_URL"),
            (dict(precedence="only", auto_config={"url": "ftp://w.example/p"}), "ERR_INVALID_ARG_VALUE"),
            (dict(precedence="only", auto_config={"script": " " * ((1 << 20) + 1)}), "ERR_INVALID_ARG_VALUE"),
        ]
        for options, code in refused:
            with self.assertRaises(proxy_watch.ProxyWatchError, msg=options) as raised:
                proxy_watch.read(**options)
            self.assertEqual(raised.exception.code, code, options)

class WatchTest(unittest.TestCase):
    def test_only_cannot_be_watched(self):
        with self.assertRaises(proxy_watch.InvalidArgValueError) as raised:
            proxy_watch.watch(lambda err, snapshot: None, precedence="only")
        self.assertEqual(raised.exception.code, "ERR_INVALID_ARG_VALUE")
        self.assertIsInstance(raised.exception, proxy_watch.ProxyWatchError)
        self.assertIsInstance(raised.exception, ValueError)

    def test_current_layers_the_captured_environment_until_closed(self):
        with proxy_watch.watch(lambda err, snapshot: None, env=ENV) as watcher:
            route = watcher.current().route("https://a.example/")
            self.assertEqual(route.steps, ["http://user:pass@proxy.example:3128/"])
            health = watcher.health()
            self.assertIsInstance(health.degraded, list)
            self.assertIsInstance(health.has_live_notifications, bool)
            self.assertIsNone(health.poll_interval)
        for call in (watcher.current, watcher.health):
            with self.assertRaises(proxy_watch.ProxyWatchError) as raised:
                call()
            self.assertEqual(raised.exception.code, "ERR_WATCHER_CLOSED")
        watcher.close()

    def test_close_returns_when_releasing_on_change_closes_the_watcher_again(self):
        script = (
            "import proxy_watch\n"
            "class Owner:\n"
            "    def __del__(self):\n"
            "        watcher.close()\n"
            "def make():\n"
            "    owner = Owner()\n"
            "    return lambda err, snapshot: owner\n"
            "watcher = proxy_watch.watch(make(), env={})\n"
            "watcher.close()\n"
            "print('closed')\n"
        )
        out = subprocess.run(
            [sys.executable, "-c", script], capture_output=True, text=True, timeout=30
        )
        self.assertEqual(out.stdout, "closed\n", out.stderr)

    def test_dropping_a_watcher_does_not_block(self):
        started = time.monotonic()
        proxy_watch.watch(lambda err, snapshot: None, env={}, poll_interval=0.05)
        gc.collect()
        self.assertLess(time.monotonic() - started, 5.0)

    @unittest.skipUnless(sys.platform.startswith("linux"), "the KDE backend is Linux only")
    def test_a_change_reaches_on_change_which_may_close_the_watcher(self):
        script = textwrap.dedent(
            """
            import os, threading, proxy_watch
            done = threading.Event()
            def on_change(err, snapshot):
                print(err.code if err else snapshot.route("http://a.example/").steps, flush=True)
                watcher.close()
                done.set()
            watcher = proxy_watch.watch(on_change, precedence="ignore")
            print(watcher.current().route("http://a.example/").steps, flush=True)
            with open(os.environ["XDG_CONFIG_HOME"] + "/kioslaverc", "w") as f:
                f.write("[Proxy Settings]\\nProxyType=1\\nhttpProxy=http://proxy.corp:8080\\n")
            if not done.wait(5):
                print("no change within 5 s")
            """
        )
        with tempfile.TemporaryDirectory() as home:
            with open(os.path.join(home, "kioslaverc"), "w") as f:
                f.write("[Proxy Settings]\nProxyType=0\n")
            env = dict(os.environ, XDG_CURRENT_DESKTOP="KDE", XDG_CONFIG_HOME=home)
            out = subprocess.run(
                [sys.executable, "-c", script], env=env, capture_output=True, text=True, timeout=30
            )
        self.assertEqual(out.stdout, "['direct']\n['http://proxy.corp:8080/']\n", out.stderr)
        self.assertEqual(out.returncode, 0, out.stderr)

    @unittest.skipUnless(sys.platform.startswith("linux"), "kioslaverc is the Linux store")
    def test_losing_the_route_is_not_reported_as_a_change(self):
        script = textwrap.dedent(
            """
            import os, shutil, time, proxy_watch
            heard = []
            watcher = proxy_watch.watch(
                lambda err, snapshot: heard.append(err.code if err else "change"),
                precedence="ignore",
            )
            shutil.rmtree(os.environ["XDG_CONFIG_HOME"])
            time.sleep(1.5)
            watcher.close()
            print(sorted(set(heard)), flush=True)
            """
        )
        home = tempfile.mkdtemp()
        with open(os.path.join(home, "kioslaverc"), "w") as f:
            f.write("[Proxy Settings]\nProxyType=1\nhttpProxy=http://proxy.corp:8080\n")
        env = dict(
            os.environ,
            XDG_CURRENT_DESKTOP="KDE",
            XDG_CONFIG_HOME=home,
            XDG_CONFIG_DIRS="/nonexistent",
            XDG_DATA_DIRS="/nonexistent",
        )
        out = subprocess.run(
            [sys.executable, "-c", script], env=env, capture_output=True, text=True, timeout=30
        )
        self.assertEqual(out.stdout, "['ERR_UNSUPPORTED']\n", out.stderr)
        self.assertEqual(out.returncode, 0, out.stderr)

    @unittest.skipUnless(
        sys.platform.startswith("linux")
        and os.uname().machine in ("x86_64", "aarch64", "armv7l", "armv8l"),
        "kioslaverc is the Linux store, and QuickJS is built for x86-64, AArch64 and ARMv7",
    )
    def test_quickjs_runs_a_fetched_script_under_the_policy(self):
        script = textwrap.dedent(
            """
            import proxy_watch
            body = ("function FindProxyForURL(u, h) { return isInNet(myIpAddress(), "
                    "'10.0.0.0', '255.0.0.0') ? 'PROXY corp.example:8080' : 'DIRECT'; }")
            snapshot = proxy_watch.read(precedence="ignore")
            inside = proxy_watch.PacPolicy(my_ip_address="10.1.2.3")
            for kwargs in [{}, {"pac": "quickjs", "script": body},
                           {"pac": "quickjs", "script": body, "policy": inside}, {"pac": "auto"}]:
                r = snapshot.route("http://a.example/", **kwargs)
                print(r.kind, r.steps, r.pac_url, r.engine)
            try:
                snapshot.route("http://a.example/", pac="native", script=body)
            except proxy_watch.ProxyWatchError as error:
                print(error.code)
            """
        )
        with tempfile.TemporaryDirectory() as home:
            with open(os.path.join(home, "kioslaverc"), "w") as f:
                f.write("[Proxy Settings]\nProxyType=2\nProxy Config Script=http://wpad.example/proxy.pac\n")
            env = dict(
                os.environ, XDG_CURRENT_DESKTOP="KDE", XDG_CONFIG_HOME=home, XDG_CONFIG_DIRS="/nonexistent"
            )
            out = subprocess.run(
                [sys.executable, "-c", script], env=env, capture_output=True, text=True, timeout=30
            )
        left = "pac None http://wpad.example/proxy.pac none"
        self.assertEqual(
            out.stdout,
            f"{left}\nsteps ['direct'] None quickjs\n"
            "steps ['http://corp.example:8080/'] None quickjs\n"
            f"{left}\nERR_PAC_ENGINE_UNAVAILABLE\n",
            out.stderr,
        )

    @unittest.skipUnless(sys.platform.startswith("linux"), "kioslaverc is the Linux store")
    def test_a_route_repr_masks_the_pac_url_password(self):
        script = textwrap.dedent(
            """
            import proxy_watch
            r = proxy_watch.read(precedence="ignore").route("http://a.example/")
            print(r.pac_url)
            print(repr(r))
            """
        )
        with tempfile.TemporaryDirectory() as home:
            with open(os.path.join(home, "kioslaverc"), "w") as f:
                f.write("[Proxy Settings]\nProxyType=2\nProxy Config Script=http://u:secret@wpad.example/proxy.pac\n")
            env = dict(
                os.environ, XDG_CURRENT_DESKTOP="KDE", XDG_CONFIG_HOME=home, XDG_CONFIG_DIRS="/nonexistent"
            )
            out = subprocess.run(
                [sys.executable, "-c", script], env=env, capture_output=True, text=True, timeout=30
            )
        self.assertEqual(
            out.stdout,
            "http://u:secret@wpad.example/proxy.pac\n"
            "Route(kind='pac', pac_url='http://***@wpad.example/proxy.pac', engine='none')\n",
            out.stderr,
        )

    @unittest.skipUnless(sys.platform.startswith("linux"), "kioslaverc is the Linux store")
    def test_a_route_repr_masks_the_password_of_a_pac_url_without_slashes(self):
        script = 'import proxy_watch; print(repr(proxy_watch.read(precedence="ignore").route("http://a.example/")))'
        for pac_url in ("pac:u:secret@wpad.example/proxy.pac", "pac:u:sec/ret@wpad.example/proxy.pac"):
            with tempfile.TemporaryDirectory() as home:
                with open(os.path.join(home, "kioslaverc"), "w") as f:
                    f.write(f"[Proxy Settings]\nProxyType=2\nProxy Config Script={pac_url}\n")
                env = dict(
                    os.environ, XDG_CURRENT_DESKTOP="KDE", XDG_CONFIG_HOME=home, XDG_CONFIG_DIRS="/nonexistent"
                )
                out = subprocess.run(
                    [sys.executable, "-c", script], env=env, capture_output=True, text=True, timeout=30
                )
            self.assertIn("@wpad.example/proxy.pac'", out.stdout, out.stderr)
            self.assertNotIn("sec", out.stdout, pac_url)

    @unittest.skipUnless(sys.platform.startswith("linux"), "kioslaverc is the Linux store")
    def test_each_os_setting_reaches_the_route_in_its_own_shape_under_each_precedence(self):
        script = textwrap.dedent(
            """
            import proxy_watch
            env = {"https_proxy": "http://env.example:3128"}
            for precedence in ["ignore", "before-system", "after-system"]:
                r = proxy_watch.read(env=env, precedence=precedence).route("https://a.example/")
                print(precedence, r.kind, r.steps, r.pac_url, r.script)
            """
        )
        from_env = "steps ['http://env.example:3128/'] None None"
        os_settings = {
            "ProxyType=2\nProxy Config Script=http://wpad.example/proxy.pac\n":
                "pac None http://wpad.example/proxy.pac None",
            "ProxyType=3\n": "wpad None None None",
            "ProxyType=1\nhttpsProxy=http://os.example:8080\n":
                "steps ['http://os.example:8080/'] None None",
        }
        for settings, from_os in os_settings.items():
            with tempfile.TemporaryDirectory() as home:
                with open(os.path.join(home, "kioslaverc"), "w") as f:
                    f.write("[Proxy Settings]\n" + settings)
                env = dict(
                    os.environ,
                    XDG_CURRENT_DESKTOP="KDE",
                    XDG_CONFIG_HOME=home,
                    XDG_CONFIG_DIRS="/nonexistent",
                )
                out = subprocess.run(
                    [sys.executable, "-c", script], env=env, capture_output=True, text=True, timeout=30
                )
            self.assertEqual(
                out.stdout,
                f"ignore {from_os}\nbefore-system {from_env}\nafter-system {from_os}\n",
                out.stderr,
            )

    def test_watch_reads_os_environ_as_it_was_at_the_call(self):
        saved = os.environ.get("https_proxy")
        bypass = {name: os.environ.pop(name) for name in ("no_proxy", "NO_PROXY") if name in os.environ}
        try:
            os.environ["https_proxy"] = "http://a.example:1"
            with proxy_watch.watch(lambda err, snapshot: None) as watcher:
                os.environ["https_proxy"] = "http://b.example:2"
                steps = watcher.current().route("https://x.example/").steps
            self.assertEqual(steps, ["http://a.example:1/"])
        finally:
            if saved is None:
                os.environ.pop("https_proxy", None)
            else:
                os.environ["https_proxy"] = saved
            os.environ.update(bypass)

    @unittest.skipUnless(sys.platform.startswith("linux"), "counts threads in /proc")
    def test_a_watcher_in_a_cycle_with_on_change_is_collected_and_stops(self):
        script = textwrap.dedent(
            """
            import gc, os, time, proxy_watch
            def threads():
                return sum(
                    open(f"/proc/self/task/{task}/comm").read().startswith("proxy-watch")
                    for task in os.listdir("/proc/self/task")
                )
            class Owner:
                def __init__(self):
                    self.watcher = proxy_watch.watch(self.on_change, precedence="ignore")
                def on_change(self, err, snapshot):
                    pass
            owner = Owner()
            deadline = time.monotonic() + 10
            while threads() == 0 and time.monotonic() < deadline:
                time.sleep(0.01)
            print(threads() > 0)
            del owner
            gc.collect()
            time.sleep(0.5)
            print(threads())
            """
        )
        with tempfile.TemporaryDirectory() as home:
            with open(os.path.join(home, "kioslaverc"), "w") as f:
                f.write("[Proxy Settings]\nProxyType=0\n")
            env = dict(
                os.environ, XDG_CURRENT_DESKTOP="KDE", XDG_CONFIG_HOME=home, XDG_CONFIG_DIRS="/nonexistent"
            )
            out = subprocess.run(
                [sys.executable, "-c", script], env=env, capture_output=True, text=True, timeout=30
            )
        self.assertEqual(out.stdout, "True\n0\n", out.stderr)

    def test_env_accepts_os_environ(self):
        proxy_watch.read(env=os.environ)
        proxy_watch.watch(lambda err, snapshot: None, env=os.environ).close()

    @unittest.skipUnless(hasattr(os, "fork"), "fork is POSIX only")
    def test_a_forked_child_is_refused_the_parents_watcher(self):
        with proxy_watch.watch(lambda err, snapshot: None, env=ENV) as watcher:
            read_end, write_end = os.pipe()
            pid = os.fork()
            if pid == 0:
                try:
                    codes = []
                    for call in (watcher.current, watcher.health):
                        try:
                            call()
                            codes.append("answered")
                        except proxy_watch.ProxyWatchError as raised:
                            codes.append(raised.code)
                    code = " ".join(codes)
                    watcher.close()
                    os.write(write_end, code.encode())
                finally:
                    os._exit(0)
            os.close(write_end)
            try:
                ready, _, _ = select.select([read_end], [], [], 10)
                out = os.read(read_end, 64).decode() if ready else "no answer within 10 s"
            finally:
                os.close(read_end)
                if not ready:
                    os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
            self.assertEqual(out, "ERR_FORKED ERR_FORKED")
            self.assertEqual(
                watcher.current().route("https://a.example/").steps,
                ["http://user:pass@proxy.example:3128/"],
            )

    def test_poll_interval_rejects_a_negative_value(self):
        with self.assertRaises(proxy_watch.InvalidArgValueError) as raised:
            proxy_watch.watch(lambda err, snapshot: None, poll_interval=-1.0)
        self.assertEqual(raised.exception.code, "ERR_INVALID_ARG_VALUE")
        self.assertIn(" -1 ", str(raised.exception))
        with self.assertRaises(ValueError):
            proxy_watch.watch(lambda err, snapshot: None, poll_interval=-(10**400))
        for value in (float("inf"), float("nan")):
            with self.assertRaises(ValueError):
                proxy_watch.watch(lambda err, snapshot: None, poll_interval=value)

    def test_a_poll_interval_of_0_or_past_every_timer_is_taken(self):
        for interval in (0.0, 1e20, 1e300, sys.float_info.max, 10**400):
            watcher = proxy_watch.watch(lambda err, snapshot: None, env={}, poll_interval=interval)
            if interval == 0.0:
                self.assertEqual(watcher.health().poll_interval, 0.0)
            watcher.close()

    def test_health_reports_the_poll_interval_before_it_is_raised(self):
        watcher = proxy_watch.watch(lambda err, snapshot: None, env={}, poll_interval=0.05)
        try:
            self.assertEqual(watcher.health().poll_interval, 0.05)
        finally:
            watcher.close()

    def test_on_change_must_be_callable(self):
        with self.assertRaises(TypeError):
            proxy_watch.watch(5)

    def test_a_cgi_environment_holding_http_proxy_is_refused(self):
        env = {"REQUEST_METHOD": "GET", "http_proxy": "http://attacker.example:1"}
        with self.assertRaises(proxy_watch.ProxyWatchError) as raised:
            proxy_watch.read(env=env)
        self.assertEqual(raised.exception.code, "ERR_CGI_HTTP_PROXY")
        with self.assertRaises(proxy_watch.ProxyWatchError) as raised:
            proxy_watch.watch(lambda err, snapshot: None, env=env)
        self.assertEqual(raised.exception.code, "ERR_CGI_HTTP_PROXY")

if __name__ == "__main__":
    unittest.main()
