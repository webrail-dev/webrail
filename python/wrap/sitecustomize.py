"""
Loaded by Python before the script of the person (`webrail wrap bot.py`). The script stays as it is: when it asks
Playwright for a browser it is given the one in which the person is signed in, and what happens there is written down for
`wrap`. It does for Python what `src/wrap/hook.ts` does for Node, and writes the same two files.

Whatever fails in here is no matter of the script, which then runs on as if this were not there. Only while a corrected
script is tried it ends instead, for then nothing may leave.
"""

import os
import re
import sys

# What could make a page send something, as Playwright calls it when it speaks to the browser.
ACTS = set(
    "click dblclick tap fill type press check uncheck selectOption setInputFiles dispatchEvent dragAndDrop drop evaluateExpression "
    "evaluateExpressionHandle evalOnSelector evalOnSelectorAll addScriptTag setContent keyboardDown keyboardUp keyboardInsertText "
    "keyboardType keyboardPress mouseMove mouseDown mouseUp mouseClick mouseWheel touchscreenTap webmcpCallTool".split()
)
MOST_SENT = 50
MOST_READ = 60
MOST_TYPED = 40
LONGEST_READ = 2_000_000
# Where the inner parts of Playwright are: until 1.64, and from 1.65 on.
INSIDE = ("playwright._impl._%s", "playwright._impl.%s")
A_REQUEST = re.compile(rb"[A-Z][A-Z-]* [^ \r\n]+ HTTP/1\.[01]\r\n")


def ask_inside(what, *a, **k):
    """
    From 1.65 on nothing inside of Playwright has a default any more, for its outside always gives everything. What is left out
    here is None, as it is there.
    """
    import inspect

    form = inspect.signature(what)
    given = form.bind_partial(*a, **k)
    for name, one in form.parameters.items():
        if one.default is one.empty and one.kind not in (one.VAR_POSITIONAL, one.VAR_KEYWORD):
            given.arguments.setdefault(name, None)
    return what(*given.args, **given.kwargs)


def is_sending(method):
    return method.upper() not in ("GET", "HEAD", "OPTIONS", "CONNECT")


def body_of(request):
    try:
        return request.post_data or ""
    except Exception:
        return ""


def has_words(kind):
    return any(word in (kind or "").lower() for word in ("json", "html", "text/plain"))


class Watch:
    """What is seen of the script, in the words of `src/wrap/plan.ts`."""

    def __init__(self, plan):
        self.plan = plan
        self.hold = bool(plan.get("hold"))
        self.report = {"launched": False, "signedIn": False, "sent": [], "held": None, "pid": os.getpid()}
        self.heard = {"read": [], "typed": []}
        self.coming = set()
        self.is_told = False
        # webrail itself is at work in the browser.
        self.is_opening = False
        self.is_ending = False
        self.is_leaving = False
        self.lent = []
        self.pages = []
        # What a page sends before the script has pressed, written or run anything in it is sent for everybody who opens it.
        # Beside each stands the question that it was asked right before, or None.
        self.touched = {}
        # Something was touched before. What a page sends that goes away then is told of by nobody.
        self.first_touch = None
        self.opens = set()
        # Whose a request is, is decided when it leaves.
        self.is_work_of = {}
        # While a correction is tried: what the script was given to read.
        self.read = []
        self.at_work = set()
        # Requests that Playwright has told of, and what each browser can show.
        self.announced = []
        self.is_shown = {}
        self.looking = []
        # Connections of pages that can be held up, by address.
        self.looked = {}

    def write(self, name, what):
        import json

        with os.fdopen(os.open(self.plan[name], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
            json.dump(what, f)

    def save(self):
        """A process that was forked from the script writes here as well, each what it has seen."""
        import json

        try:
            with open(self.plan["report"], encoding="utf-8") as f:
                others = json.load(f)
            self.report["sent"] += [line for line in others["sent"] if line not in self.report["sent"]]
            self.report["held"] = self.report["held"] or others["held"]
            if others.get("isUnseen"):
                self.report["isUnseen"] = True
        except (OSError, ValueError):
            pass
        self.write("report", self.report)

    def at_the_end(self):
        self.save()
        # The script has not closed it.
        for lent in self.lent:
            lent.say_goodbye()
        if self.plan.get("heard"):
            self.write("heard", self.heard)

    # What is sent

    def line(self, method, url):
        return "%s %s" % (method.upper(), url.split("?")[0])

    def note(self, line):
        """Written down before it leaves, for the script may be ended at any time."""
        if len(self.report["sent"]) < MOST_SENT and line not in self.report["sent"]:
            self.report["sent"].append(line)
            self.save()

    def stays_here(self, line, says=None):
        """Something is about to be sent. It is written down, or while a correction is tried it stays here and the run ends."""
        if self.report["held"]:
            # The run has ended before. This is said on the way out.
            return True
        if not self.hold:
            self.note(line)
            return False
        self.report.update(held=line, says=(says or line)[:4000], read=list(self.read))
        self.save()
        return True

    def leave(self, code=0):
        """
        Ends the run from below the pages. Nothing of a script catches this by chance, and on its way out it closes what the
        script has opened. One that does not come to its end is ended.
        """
        import threading

        self.is_leaving = True
        late = threading.Timer(20, os._exit, [code])
        late.daemon = True
        late.start()
        raise SystemExit(code)

    async def end_here(self):
        """The same from inside of a page. The browser of the person goes home first."""
        import asyncio

        if self.is_ending:
            await asyncio.get_running_loop().create_future()
        self.is_ending = True
        await self.look()
        for lent in self.lent:
            await lent.go_home()
        os._exit(0)

    async def cannot_see(self):
        self.report["isUnseen"] = True
        self.save()
        await self.end_here()

    async def passes(self, method, url, data=None):
        import json

        says = data if isinstance(data, str) else data.decode("utf-8", "replace") if isinstance(data, bytes) else json.dumps(data) if data is not None else ""
        if is_sending(method) and self.stays_here(self.line(method, url), "%s %s" % (url, says)):
            await self.end_here()

    def cannot_read(self, why):
        """From here on nobody knows what is sent."""
        self.report["isUnseen"] = True
        self.save()
        if self.hold:
            sys.stderr.write("webrail wrap: the script sends in a way that cannot be read (%s)\n" % why)
            self.leave(70)

    def passes_below(self, data, scheme):
        """A request in the words of HTTP/1.1, whichever library has written it."""
        head = bytes(data[:8192]).split(b"\r\n\r\n")[0].decode("latin-1").split("\r\n")
        method, place = head[0].split(" ")[:2]
        headers = {k.strip().lower(): v.strip() for k, _, v in (h.partition(":") for h in head[1:])}
        url = place if place.startswith("http") else "%s://%s%s" % (scheme, headers.get("host", ""), place)
        if "upgrade" in headers:
            # From here on it is no HTTP any more, and anything can be said.
            if self.stays_here(self.line("WS", url.replace("http", "ws", 1)), url):
                self.leave()
        elif is_sending(method):
            if self.stays_here(self.line(method, url), url):
                self.leave()
        elif method == "GET":
            self.hear(url)

    def talks_otherwise(self, where):
        """A connection on which the script says something that is no HTTP: to a mail server, a database."""
        if where and self.stays_here(where):
            self.leave()

    # What is read

    def hear(self, url, body=None, loop=None):
        if not self.plan.get("heard") or self.is_opening or not url.startswith(("http:", "https:")):
            return
        one = next((r for r in self.heard["read"] if r["url"] == url), None)
        if one is None and len(self.heard["read"]) < MOST_READ:
            one = {"url": url, "body": ""}
            self.heard["read"].append(one)
        if one is None or one["body"] or body is None:
            return

        async def read():
            try:
                text = await body()
                if len(text) <= LONGEST_READ:
                    one["body"] = text
            except Exception:
                pass

        task = loop.create_task(read())
        self.coming.add(task)
        task.add_done_callback(self.coming.discard)

    def on_response(self, r):
        try:
            q = r.request
            if q.method == "GET" and r.ok and q.resource_type in ("document", "xhr", "fetch") and has_words(r.headers.get("content-type")):
                self.hear(r.url, r.text, r._loop)
        except Exception:
            pass

    def write_down_typed(self, params):
        typed = self.heard["typed"]
        for given in [params, *(params.get("options") or [])]:
            for one in (given.get(name) for name in ("value", "text", "label", "valueOrLabel")):
                if self.plan.get("heard") and isinstance(one, str) and one.strip() and len(typed) < MOST_TYPED and one not in typed:
                    typed.append(one)

    def read_down(self, value):
        """Whatever a page gives back to the script, it has read. It comes as Playwright packs it."""
        if isinstance(value, dict):
            if "guid" not in value:
                for one in value.values():
                    self.read_down(one)
        elif isinstance(value, (list, tuple)):
            for one in value:
                self.read_down(one)
        elif isinstance(value, (str, int, float)) and any(c.isalnum() for c in str(value)):
            self.read = [*self.read[-29:], str(value)[:2000]]

    # The pages

    def touch(self, ask):
        """
        What has left until now left before the touch, also when it is told of later. So the page is asked something first. It
        tells everything in its order: what it has told of by the time it answers was there already.
        """
        for page in self.pages:
            if page not in self.touched and not page.is_closed():
                self.touched[page] = ask(page.main_frame)
                self.touched[page].add_done_callback(lambda f: f.cancelled() or f.exception())
                self.first_touch = self.first_touch or self.touched[page]

    def is_touched(self, page=None):
        """Without a page: whether anything was."""
        asked = self.touched.get(page, False) if page else self.first_touch or False
        return asked is None or (asked is not False and asked.done())

    def is_work(self, request):
        if request not in self.is_work_of:
            try:
                self.is_work_of[request] = self.is_touched(request.frame._page)
            except Exception:
                # It belongs to no page that is known yet.
                self.is_work_of[request] = self.is_touched()
        return self.is_work_of[request]

    def follow(self, page):
        if page in self.pages:
            return
        # It was opened by a press, or by the script, which then says where it goes.
        if any(self.is_touched(p) for p in self.pages):
            self.touched[page] = None
        self.pages.append(page)

        def moved(frame):
            if frame == page.main_frame and page in self.opens:
                self.opens.discard(page)
                self.touched.pop(page, None)

        page.on("framenavigated", moved)
        page.on("websocket", lambda ws: self.follow_socket(page, ws))

    def do(self, loop, what):
        """Beside everything else, and without a word when it does not work."""

        async def quietly():
            try:
                await what
            except Exception:
                pass

        task = loop.create_task(quietly())
        self.at_work.add(task)
        task.add_done_callback(self.at_work.discard)
        return task

    def follow_socket(self, page, ws):
        """A page can also talk on a connection that stays open. What it says there after it was touched is sending."""
        if not self.hold:
            ws.on("framesent", lambda *_: self.is_touched(page) and self.note(self.line("WS", ws.url)))
        elif self.looked.get(ws.url, 0) > 0:
            self.looked[ws.url] -= 1
        else:
            # A worker opens one of its own, for example.
            self.report["isUnseen"] = True
            page._loop.create_task(self.cannot_see())

    def socket_says(self, route, said):
        """A message on its way to the site, whoever lets it go. True when it stays here."""
        if not self.is_touched() or not self.stays_here(self.line("WS", route.url), said["message"]):
            return False
        route._loop.create_task(self.end_here())
        return True

    async def announcement_of(self, method, url, body):
        """The announcement of a request can come a moment after it is shown."""
        import asyncio

        for _ in range(7):
            one = next((r for r in self.announced if r.method == method and r.url == url and body_of(r) == body), None)
            if one:
                self.announced.remove(one)
                return one
            await asyncio.sleep(0.01)
        return None

    async def see_all(self, browser):
        """
        The browser as a whole shows every request to whoever asks, and has asked before a page was loaded: behind whatever
        the script lets go, and also what a page sends while it goes away or is closed. Playwright announces the requests of
        pages that stay, and lets those go without a word. While nothing may leave, this place decides about all, before they
        leave. In a run that counts it only looks at what may come from a page that goes away, when the answer is there, and
        holds up none. False when the browser cannot be asked, as only a Chromium can.
        """
        try:
            whole = await browser.new_browser_cdp_session()

            async def decide(it):
                r, stays = it["request"], False
                if not self.hold:
                    await ask_inside(whole.send, "Fetch.continueRequest", {"requestId": it["requestId"]})
                if is_sending(r["method"]):
                    line, body = self.line(r["method"], r["url"]), r.get("postData") or ""
                    # Two that go to one address at the same time are told apart by what they say.
                    one = await self.announcement_of(r["method"], r["url"], body)
                    # In a run that counts, one that was announced was looked at when it left.
                    is_theirs = self.hold and self.is_work(one) if one else self.is_touched()
                    stays = is_theirs and self.stays_here(line, "%s %s" % (line, body))
                if self.hold:
                    how = {"requestId": it["requestId"], **({"errorReason": "Aborted"} if stays else {})}
                    try:
                        await ask_inside(whole.send, "Fetch.failRequest" if stays else "Fetch.continueRequest", how)
                    finally:
                        if stays:
                            await self.end_here()

            whole.on("Fetch.requestPaused", lambda it: self.do(whole._loop, decide(it)))
            kinds = [{}] if self.hold else [{"resourceType": kind, "requestStage": "Response"} for kind in ("Ping", "Fetch")]
            look = ("Fetch.enable", {"patterns": [{"urlPattern": "*", **kind} for kind in kinds]})
            await ask_inside(whole.send, *look)
            self.looking.append((whole, look))
            return True
        except Exception:
            return False

    async def while_closing(self, page, close):
        """
        What a page still sends at its end is lost when somebody looks at it. So in a run that counts nobody does while
        something is closed. While nothing may leave it is of interest that something would have.
        """
        import asyncio

        if not self.hold and self.looking:
            # A browser does not always answer to this while something is closed.
            await asyncio.wait([self.do(whole._loop, ask_inside(whole.send, "Fetch.disable")) for whole, _ in self.looking], timeout=0.5)
        try:
            await close
            if self.hold and page and self.is_touched(page):
                # It is shown a moment later.
                await asyncio.sleep(0.1)
        finally:
            if not self.hold:
                for whole, (method, params) in self.looking:
                    try:
                        if hasattr(whole._channel, "send_no_reply"):
                            whole._channel.send_no_reply("send", None, {"method": method, "params": params})
                        else:
                            self.do(whole._loop, ask_inside(whole.send, method, params))
                    except Exception:
                        pass

    async def watch(self, context):
        if getattr(context, "_wrap_is_watched", False):
            return
        context._wrap_is_watched = True
        if self.hold:
            # An older Playwright has no way to hold such a connection up.
            if not hasattr(context, "route_web_socket"):
                await self.cannot_see()
            await context.route_web_socket(lambda _: True, lambda ws: ws.connect_to_server() and None)
        browser = context.browser
        if browser and browser not in self.is_shown:
            self.is_shown[browser] = context._loop.create_task(self.see_all(browser))
        is_seen = bool(browser) and await self.is_shown[browser]
        context.on("page", self.follow)
        for page in context.pages:
            self.follow(page)
        if self.plan.get("heard"):
            context.on("response", self.on_response)

        def told(r):
            if is_sending(r.method):
                if is_seen:
                    self.announced.append(r)
                if self.is_work(r) and not self.hold:
                    self.note(self.line(r.method, r.url))

        context.on("request", told)
        if self.hold and not is_seen:
            await ask_inside(context.route, "**/*", lambda route, *_: context._loop.create_task(self.let_through(route)))

    async def let_through(self, route):
        await self.stop_when_sending(route)
        await ask_inside(route.fallback)

    async def stop_when_sending(self, route, method=None, url=None):
        """With another method when the script gives it one."""
        r = route.request
        line = self.line(method or r.method, url or r.url)
        if is_sending(method or r.method) and self.is_work(r) and (self.hold or method) and self.stays_here(line, "%s %s" % (line, body_of(r))):
            try:
                await ask_inside(route.abort)
            except Exception:
                pass
            await self.end_here()

    async def look(self):
        """What the last page showed. It is read before the browser goes away, for whoever has to correct the script."""
        import asyncio

        if self.coming:
            await asyncio.wait(set(self.coming), timeout=1)
        if self.is_told:
            return
        self.is_told = True
        page = next((p for p in reversed(self.pages) if not p.is_closed()), None)
        if page:
            shows, title = "", ""
            try:
                title = await asyncio.wait_for(page.title(), 2)
                shows = await asyncio.wait_for(ask_inside(ask_inside(page.locator, "body").aria_snapshot, timeout=4000), 5)
            except Exception:
                pass
            self.report["page"] = {"url": page.url, "title": title, "shows": shows[:12_000]}
        self.save()


class Lent:
    """
    The browser in which the person is signed in. A program of webrail holds its lock, lends the sign-ins that the browser
    has forgotten and takes them home. It is spoken to through its own two pipes, so no port into that browser is open.
    """

    def __init__(self, plan, headless):
        import subprocess

        self.program = subprocess.Popen([*plan["lend"], plan["site"], "headless" if headless in (None, True) else "window", *(["trial"] if plan.get("hold") else [])], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            self.how = self.answer()
        except BaseException:
            self.end()
            raise

    def answer(self):
        import json

        said = json.loads(self.program.stdout.readline() or b'{"error": "it did not open"}')
        if "error" in said:
            raise RuntimeError(said["error"])
        return said

    def ask(self, what):
        import json

        self.program.stdin.write(json.dumps(what).encode() + b"\n")
        self.program.stdin.flush()
        return self.answer()

    def end(self):
        self.program.stdin.close()
        self.program.wait(timeout=20)
        self.program.stdout.close()

    def follow(self, watch, context):
        """What the sites change in the sign-ins is taken home on the way as well, for a program can be ended at any time."""
        self.context, self.watch, self.cookies, self.is_home = context, watch, None, False
        telling = []

        async def tell():
            try:
                self.cookies = await ask_inside(context.cookies)
                if not self.is_home:
                    self.ask({"cookies": self.cookies})
            except Exception:
                pass
            finally:
                telling.clear()

        def answered(r):
            if not telling and not self.is_home and r.request.resource_type in ("document", "xhr", "fetch"):
                telling.append(context._loop.create_task(tell()))

        context.on("response", answered)

    async def go_home(self):
        if self.is_home:
            return
        await self.watch.look()
        try:
            self.cookies = await ask_inside(self.context.cookies)
        except Exception:
            pass
        self.say_goodbye()
        try:
            await ask_inside(self.close, self.context)
        finally:
            await self.context._loop.run_in_executor(None, self.end)

    def say_goodbye(self):
        if self.is_home:
            return
        self.is_home = True
        try:
            if self.cookies is not None:
                self.ask({"cookies": self.cookies, "end": True})
        except Exception:
            pass


def keeps_bound_sign_ins(folder):
    """Where the browser ties a sign-in to itself it writes the site of it into this file."""
    for inner in ("", "Network"):
        try:
            with open(os.path.join(folder, "Default", inner, "Device Bound Sessions"), "rb") as f:
                if b"https://" in f.read():
                    return True
        except OSError:
            pass
    return False


def wait_out_proofs(context, page, folder):
    """Beside such a sign-in stands a proof that ends soon and that the browser renews. A page that is opened in its last
    moment would come too late with it, and a strict site ends the sign-in. As `bound-sign-in.ts` does it."""
    import time

    if not keeps_bound_sign_ins(folder):
        return
    try:
        cdp = yield context.new_cdp_session(page)
        known = []
        cdp.on("Network.deviceBoundSessionsAdded", lambda e: known.extend(e.get("sessions") or []))
        yield cdp.send("Network.enable")
        yield cdp.send("Network.enableDeviceBoundSessions", {"enable": True})
        for _ in range(40):
            if known:
                break
            yield page.wait_for_timeout(50)
        proofs = {(c["name"], c["domain"].lstrip("."), c["path"]) for s in known for c in s.get("cookieCravings") or []}
        cookies = yield context.cookies()
        left = [c["expires"] - time.time() for c in cookies if (c["name"], c["domain"].lstrip("."), c["path"]) in proofs]
        left = [seconds for seconds in left if 0 < seconds < 5]
        if left:
            yield page.wait_for_timeout(max(left) * 1000 + 50)
        yield cdp.detach()
    except Exception:
        # an older browser does not know the question
        pass


def opening(watch, kind, start, headless):
    """The steps of opening it, for both forms of Playwright. Each `yield` is something to wait for."""
    lent = yield lambda: Lent(watch.plan, headless)
    context = None
    try:
        watch.is_opening = True
        context = yield start(kind, lent.how["dir"], **lent.how["options"])
        page = context.pages[0] if context.pages else (yield context.new_page())
        yield from wait_out_proofs(context, page, lent.how["dir"])
        for url in lent.how["first"]:
            try:
                yield page.goto(url, wait_until="commit", timeout=5000)
            except Exception:
                pass
        add = lent.ask({"cookies": (yield context.cookies())})["add"]
        if add:
            yield context.add_cookies(add)
    except Exception:
        # Nobody else gets it while it is open.
        try:
            if context:
                yield context.close()
        finally:
            yield lent.end
        raise
    finally:
        watch.is_opening = False
    lent.follow(watch, context._impl_obj)
    lent.close = type(context._impl_obj).close
    watch.lent.append(lent)
    yield watch.watch(context._impl_obj)
    watch.report["signedIn"] = True
    watch.save()
    return context, page, lent.go_home


def in_turn(steps, sync):
    """Goes through the steps where every call of Playwright has its answer at once."""
    import inspect

    try:
        what = next(steps)
        while True:
            try:
                got = sync(what) if inspect.iscoroutine(what) else what() if callable(what) else what
            except BaseException as err:
                what = steps.throw(err)
            else:
                what = steps.send(got)
    except StopIteration as end:
        return end.value


async def in_turn_waiting(steps):
    """The same where they are awaited."""
    import asyncio
    import inspect

    try:
        what = next(steps)
        while True:
            try:
                got = await what if inspect.isawaitable(what) else await asyncio.get_running_loop().run_in_executor(None, what) if callable(what) else what
            except BaseException as err:
                what = steps.throw(err)
            else:
                what = steps.send(got)
    except StopIteration as end:
        return end.value


def as_browser(kind, context, first, close, is_async):
    """The browser of the person in the shape of the one that the script has asked for."""
    unused = [first]

    def call(f):
        if not is_async:
            return f

        async def later(*a, **k):
            import inspect

            got = f(*a, **k)
            return await got if inspect.isawaitable(got) else got

        return later

    def new_page(*_, **__):
        return unused.pop() if unused else context.new_page()

    class Shape:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            await self.close()

        def __enter__(self):
            return self

        def __exit__(self, *_):
            self.close()

    class Own(Shape):
        """A script that opens a context of its own would be a stranger there again."""

        def __getattr__(self, name):
            return getattr(context, name)

    own = Own()
    own.new_page = call(new_page)
    own.close = call(lambda **_: None)
    is_browser = Shape()
    is_browser.new_page = call(new_page)
    is_browser.new_context = call(lambda *_, **__: own)
    is_browser.close = close
    is_browser.contexts = [own]
    is_browser.browser_type = kind
    is_browser.version = ""
    is_browser.is_connected = lambda: True
    is_browser.on = is_browser.once = is_browser.remove_listener = lambda *_: None
    return is_browser


def follow_script(plan):
    import atexit

    watch = Watch(plan)

    def careful(change, is_needed=True):
        """
        Nothing that goes wrong here is a matter of the script, unless nothing may leave. When a Playwright is another one
        than this knows, `wrap` is told that not everything was seen.
        """

        def safely(*a):
            try:
                return change(*a)
            except Exception:
                if is_needed and "isUnseen" not in watch.report:
                    watch.report["isUnseen"] = True
                    watch.save()
                if watch.hold:
                    raise

        return safely

    # Inside of Playwright: the same for both of its forms.

    def everything_said(module):
        """Whatever a script asks for goes to the browser as a message with a name, in this one place."""
        import asyncio
        import functools
        import types

        kind = module.Connection
        # What it is called, and what has to come with a message. The first gives back something that has the answer, the second the answer.
        named, besides = ("_send_message_to_server", []) if hasattr(kind, "_send_message_to_server") else ("send_message_to_server", [{"internal": True}])
        real = getattr(kind, named)

        def answer_of(asked):
            return getattr(asked, "future", asked)

        @functools.wraps(real)
        def tell(self, owner, name, params, *a, **k):
            if name in ACTS:
                # It takes a moment until the run has ended, and in that the script would go on. It gets no answer any more:
                # an error would end it before the last page was read. On the way out nobody may wait for that.
                if watch.hold and (watch.report["held"] or "isUnseen" in watch.report):
                    if watch.is_leaving:
                        raise RuntimeError("it stays here")
                    never = asyncio.get_running_loop().create_future()
                    return never if besides else types.SimpleNamespace(future=never)
                question = {"expression": "1", "arg": {"value": {"v": "undefined"}, "handles": []}}
                careful(watch.touch)(lambda frame: answer_of(real(self, frame, "evaluateExpression", question, *besides)))
                careful(watch.write_down_typed)(params)
            elif type(owner).__name__ == "WebSocketRoute":
                if name == "connect":
                    watch.looked[owner.url] = watch.looked.get(owner.url, 0) + 1
                elif name == "sendToServer" and careful(watch.socket_says)(owner, params):
                    raise RuntimeError("it stays here")
            asked = real(self, owner, name, params, *a, **k)
            if watch.hold and type(owner).__name__ in ("Frame", "ElementHandle", "JSHandle", "Page"):
                answer_of(asked).add_done_callback(lambda f: f.cancelled() or f.exception() or careful(watch.read_down, False)(f.result()))
            return asked

        setattr(kind, named, tell)

    def frames_go(module):
        go = module.Frame.goto

        async def goto(self, *a, **k):
            page = self._page
            if page and self == page.main_frame:
                watch.opens.add(page)
            try:
                return await go(self, *a, **k)
            finally:
                watch.opens.discard(page)

        module.Frame.goto = goto

    def browsers_open(module):
        import functools

        kind = module.BrowserType
        for name in ("launch", "launch_persistent_context", "connect_over_cdp"):
            real = getattr(kind, name)

            def opened(real=real, name=name):
                @functools.wraps(real)
                async def start(self, *a, **k):
                    got = await real(self, *a, **k)
                    watch.report["launched"] = True
                    if not watch.is_opening:
                        for context in [got] if name == "launch_persistent_context" else got.contexts:
                            await watch.watch(context)
                    return got

                return start

            setattr(kind, name, opened())

    def browser_opens(module):
        new, close = module.Browser.new_context, module.Browser.close

        async def new_context(self, *a, **k):
            context = await new(self, *a, **k)
            await watch.watch(context)
            return context

        async def closed(self, *a, **k):
            await watch.look()
            return await close(self, *a, **k)

        module.Browser.new_context, module.Browser.close = new_context, closed

    def contexts_close(module):
        import functools

        close = module.BrowserContext.close

        @functools.wraps(close)
        async def closed(self, *a, **k):
            await watch.while_closing(None, close(self, *a, **k))

        module.BrowserContext.close = closed

    def pages_close(module):
        close = module.Page.close

        async def closed(self, *a, **k):
            await watch.while_closing(self, close(self, *a, **k))

        module.Page.close = closed

    def requests_beside_pages(module):
        import inspect

        kind = module.APIRequestContext
        send = kind._inner_fetch
        form = inspect.signature(send)

        async def fetch(self, *a, **k):
            given = form.bind(self, *a, **k).arguments
            asked = given.get("request")
            method = given.get("method") or (asked.method if asked else "GET")
            await watch.passes(method, given.get("url") or asked.url, given.get("data") or given.get("form"))
            answer = await send(self, *a, **k)
            if method.upper() == "GET" and answer.ok and has_words(answer.headers.get("content-type")):
                watch.hear(answer.url, answer.text, self._loop)
            return answer

        kind._inner_fetch = fetch

    def routes_let_go(module):
        """A script can let requests go on by itself, before anybody else is asked."""
        import inspect

        for name in ("continue_", "fetch"):
            real = getattr(module.Route, name)
            form = inspect.signature(real)

            def looking(real=real, form=form):
                async def go(self, *a, **k):
                    given = form.bind(self, *a, **k).arguments
                    await watch.stop_when_sending(self, given.get("method"), given.get("url"))
                    return await real(self, *a, **k)

                return go

            setattr(module.Route, name, looking())

    # Around it: the browser of the person, and the end.

    def lending(is_async):
        @careful
        def change(module):
            kind = module.BrowserType
            launch, start = kind.launch, kind.launch_persistent_context

            def closer(self, go_home):
                if is_async:
                    return lambda **_: go_home()
                return lambda **_: self._sync(go_home())

            def is_ours(self):
                return bool(plan.get("site")) and self.name == "chromium"

            def not_ours(err):
                # Better a script that is nobody there than one that does not run.
                watch.report["notSignedIn"] = str(err) or type(err).__name__

            def given(self, opened, wants_browser):
                context, page, go_home = opened
                close = closer(self, go_home)
                if wants_browser:
                    return as_browser(self, context, page, close, is_async)
                context.close = close
                return context

            def patched(real, wants_browser):
                if is_async:

                    async def later(self, *a, **k):
                        if not is_ours(self):
                            return await real(self, *a, **k)
                        try:
                            return given(self, await in_turn_waiting(opening(watch, self, start, k.get("headless"))), wants_browser)
                        except Exception as err:
                            not_ours(err)
                            return await real(self, *a, **k)

                    return later

                def now(self, *a, **k):
                    if not is_ours(self):
                        return real(self, *a, **k)
                    try:
                        return given(self, in_turn(opening(watch, self, start, k.get("headless")), self._sync), wants_browser)
                    except Exception as err:
                        not_ours(err)
                        return real(self, *a, **k)

                return now

            kind.launch, kind.launch_persistent_context = patched(launch, True), patched(start, False)

        return change

    @careful
    def sync_ends(module):
        kind = module.PlaywrightContextManager
        leave = kind.__exit__

        def end(self, *a):
            sync = self._playwright._sync
            if not self._exit_was_called:
                for lent in watch.lent:
                    careful(lambda: sync(lent.go_home()), False)()
                careful(lambda: sync(watch.look()), False)()
            return leave(self, *a)

        kind.__exit__ = end

    @careful
    def async_ends(module):
        kind = module.PlaywrightContextManager
        leave = kind.__aexit__

        async def end(self, *a):
            if not self._exit_was_called:
                for steps in [*(lent.go_home() for lent in watch.lent), watch.look()]:
                    try:
                        await steps
                    except Exception:
                        pass
            return await leave(self, *a)

        kind.__aexit__ = end

    # Below every library: what it hands to a connection, before it is encrypted. The first words say in which way it talks.

    import weakref

    links = weakref.WeakKeyDictionary()
    hidden = []

    def where(link):
        try:
            at = link.getpeername() if hasattr(link, "getpeername") else None
        except OSError:
            at = None
        if isinstance(at, tuple):
            return "%s %s:%s" % ("UDP" if link.type & 0xF == 2 else "TCP", at[0], at[1])
        return "UNIX %s" % at if at else "TCP %s" % (getattr(link, "server_hostname", None) or "somewhere")

    def first_words(link, data, scheme):
        words = bytes(data[:8192])
        if not words:
            return
        if A_REQUEST.match(words):
            links[link] = "http"
            watch.passes_below(words, scheme)
        elif links.get(link) == "new":
            links[link] = "known"
            if words.startswith(b"PRI * HTTP/2"):
                watch.cannot_read("HTTP/2")
            elif words.startswith(b"\x16\x03"):
                # It is encrypted, and what goes into it is looked at where Python does that. A library can do it itself.
                if not hidden:
                    watch.cannot_read("encrypted by a library of its own")
                hidden[-1:] = []
            else:
                watch.talks_otherwise(where(link))

    def is_said(link, data, scheme):
        state = links.get(link)
        # Of a connection that is known to speak HTTP only what begins like a request is of interest.
        if state == "new" or (state == "http" and bytes(data[:1]).isupper()):
            careful(first_words)(link, data, scheme)

    def goes_through(kind, name, scheme):
        real = getattr(kind, name)

        def send(self, data, *a):
            if scheme == "https" or not hasattr(self, "_sslobj"):
                if scheme == "https" and self not in links and not self.server_side:
                    links[self] = "new"
                is_said(self, data, scheme)
            return real(self, data, *a)

        setattr(kind, name, send)

    @careful
    def without_sockets(module):
        """On Windows asyncio connects and sends through the system itself, past the socket."""
        kind = module.IocpProactor
        connect, send, sendto = kind.connect, kind.send, kind.sendto

        def connecting(self, link, *a, **k):
            links[link] = "new"
            return connect(self, link, *a, **k)

        def sending(self, link, data, *a, **k):
            if link in links:
                is_said(link, data, "http")
            return send(self, link, data, *a, **k)

        def alone(self, link, data, flags=0, addr=None):
            careful(watch.talks_otherwise)("UDP %s:%s" % addr[:2] if addr else where(link))
            return sendto(self, link, data, flags, addr)

        kind.connect, kind.send, kind.sendto = connecting, sending, alone

    @careful
    def sockets(module):
        kind = module.socket
        for name in ("send", "sendall"):
            goes_through(kind, name, "http")
        pair, sendto = module.socketpair, kind.sendto

        def connecting(real):
            def connect(self, *a):
                # What is a connection of the script to somewhere, and not one that came to it.
                links[self] = "new"
                return real(self, *a)

            return connect

        kind.connect, kind.connect_ex = connecting(kind.connect), connecting(kind.connect_ex)

        def with_itself(*a, **k):
            both = pair(*a, **k)
            for one in both:
                links.pop(one, None)
            return both

        def alone(self, data, *a):
            to = a[-1]
            careful(watch.talks_otherwise)("UDP %s:%s" % to[:2] if isinstance(to, tuple) else "UNIX %s" % to)
            return sendto(self, data, *a)

        module.socketpair, kind.sendto = with_itself, alone
        if hasattr(kind, "sendmsg"):
            many = kind.sendmsg

            def sendmsg(self, buffers, *a):
                buffers = list(buffers)
                if buffers and links.get(self) in ("new", "http") and not hasattr(self, "_sslobj"):
                    careful(first_words)(self, buffers[0], "http")
                return many(self, buffers, *a)

            kind.sendmsg = sendmsg

    @careful
    def encrypted(module):
        for kind, name in ((module.SSLSocket, "send"), (module.SSLSocket, "write"), (module.SSLObject, "write")):
            goes_through(kind, name, "https")
        wrap = module.SSLContext.wrap_bio

        def wrap_bio(self, *a, **k):
            hidden.append(True)
            return wrap(self, *a, **k)

        module.SSLContext.wrap_bio = wrap_bio

    outside = "playwright.%s_api"
    inner = {
        "browser_type": browsers_open,
        "browser": browser_opens,
        "browser_context": contexts_close,
        "page": pages_close,
        "frame": frames_go,
        "connection": everything_said,
        "fetch": requests_beside_pages,
        "network": routes_let_go,
    }
    unseen = set(inner)

    def part(name, change):
        def attached(module):
            change(module)
            unseen.discard(name)

        return careful(attached)

    def is_whole(module):
        """
        Playwright is loaded now, and all of its parts with it. A part that has not come has another name in this Playwright,
        and nothing is seen of what it does.
        """
        if unseen:
            watch.cannot_read("a Playwright that webrail does not know")

    after = {
        "socket": sockets,
        "ssl": encrypted,
        "asyncio.windows_events": without_sockets,
        **{where % name: part(name, change) for name, change in inner.items() for where in INSIDE},
        outside % "sync" + "._generated": lending(False),
        outside % "async" + "._generated": lending(True),
        outside % "sync" + "._context_manager": sync_ends,
        outside % "async" + "._context_manager": async_ends,
        outside % "sync": is_whole,
        outside % "async": is_whole,
    }
    for name in [n for n in after if n in sys.modules]:
        after.pop(name)(sys.modules[name])

    looked_for = []

    class AfterLoading:
        """Tells when one of these was loaded. It is found by the others, as it would be without this."""

        @staticmethod
        def find_spec(name, path=None, target=None):
            if name not in after or name in looked_for:
                return None
            import importlib.util

            looked_for.append(name)
            try:
                spec = importlib.util.find_spec(name)
            finally:
                looked_for.remove(name)
            if spec is None or spec.loader is None:
                return spec
            load = spec.loader.exec_module

            def exec_module(module):
                load(module)
                # Somebody may have asked for it before without loading it.
                change = after.pop(name, None)
                if change:
                    change(module)

            spec.loader.exec_module = exec_module
            return spec

    say = sys.excepthook

    def failed(kind, err, trace):
        def tell():
            import traceback

            # What went wrong stands last in Python, and is asked for first.
            watch.report["error"] = "".join([*traceback.format_exception_only(kind, err), *traceback.format_exception(kind, err, trace)])
            watch.save()

        careful(tell, False)()
        say(kind, err, trace)

    watch.save()
    sys.meta_path.insert(0, AfterLoading)
    sys.excepthook = failed
    atexit.register(careful(watch.at_the_end))


def begin():
    import json

    plan = json.loads(os.environ.get("WEBRAIL_WRAP_PLAN", "null"))
    # A program that only starts the script, such as poetry, hands this on to it.
    if not plan or os.path.realpath(sys.argv[0]) != os.path.realpath(plan["script"]):
        return
    # What the script starts itself is not looked at, and finds everything as it was.
    del os.environ["WEBRAIL_WRAP_PLAN"]
    if plan.get("path") is None:
        os.environ.pop("PYTHONPATH", None)
    else:
        os.environ["PYTHONPATH"] = plan["path"]
    try:
        follow_script(plan)
    except Exception as err:
        if plan.get("hold"):
            sys.stderr.write("webrail wrap: %s\n" % err)
            os._exit(70)


def the_one_that_this_hides():
    """There can be a `sitecustomize` of this computer. It is loaded as it would be without this one."""
    import importlib.util
    from importlib.machinery import PathFinder

    here = os.path.dirname(os.path.realpath(__file__))
    sys.path[:] = [p for p in sys.path if os.path.realpath(p or ".") != here]
    spec = PathFinder.find_spec("sitecustomize", sys.path)
    if spec and spec.loader:
        module = importlib.util.module_from_spec(spec)
        sys.modules["sitecustomize"] = module
        spec.loader.exec_module(module)


try:
    begin()
finally:
    the_one_that_this_hides()
