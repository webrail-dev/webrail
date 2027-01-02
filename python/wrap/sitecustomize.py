"""
Loaded by Python before the script of the person (`webrail wrap bot.py`). The script stays as it is: when it asks
Playwright for a browser it is given the one in which the person is signed in, and what happens there is written down for
`wrap`. It does for Python what `src/wrap/hook.ts` does for Node, and writes the same two files.

Whatever fails in here is no matter of the script, which then runs on as if this were not there. Only while a corrected
script is tried it ends instead, for then nothing may leave.
"""

import contextvars
import os
import re
import sys

# While this looks at a page itself. That is nothing that the script does.
OURS = contextvars.ContextVar("webrail_looks", default=False)

# Stands in a tab while webrail puts something into it (`session-storage.ts`).
GIVES = "__wr_gives"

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
MOST_PLACES = 400
# Where the inner parts of Playwright are: until 1.64, and from 1.65 on.
INSIDE = ("playwright._impl._%s", "playwright._impl.%s")
A_REQUEST = re.compile(rb"[A-Z][A-Z-]* [^ \r\n]+ HTTP/1\.[01]\r\n")


def texts_in(source):
    """Every text of a script, also those inside of code that is a text itself. Quick, and only to ask the page which are about it."""
    for m in re.finditer(r"""("{3}|'{3}|["'`])((?:\\.|(?!\1)[^\\]){1,4000}?)\1""", source):
        yield m[2]
        if re.search("[\"'`]", m[2]):
            yield from texts_in(m[2])


def stands_in(shown, words):
    """Whether these words stand there by themselves, and not inside of a longer word or number."""
    ends = (r"(?<![^\W_])" if words[0].isalnum() else "", r"(?![^\W_])" if words[-1].isalnum() else "")
    return re.search(ends[0] + re.escape(words) + ends[1], shown) is not None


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
        # What the script has typed and nobody knows where it has it from: neither the script nor its arguments hold it, and it
        # was read on no page. A password from a variable of the computer is such a one. It is taken out of what is written down.
        self.ever_typed = set()
        # Whatever it has typed, also what it holds itself. In a field of the page that is no word of the page.
        self.in_fields = set()
        self.of_the_site = set()
        try:
            with open(plan["script"], encoding="utf-8") as f:
                self.source = f.read()
        except (OSError, ValueError):
            self.source = ""
        self.coming = set()
        self.telling = None
        # webrail itself is at work in the browser.
        self.is_opening = False
        self.is_ending = False
        self.left_for_looking = 2.5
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
        line = self.without_typed(line)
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
        self.report.update(held=self.without_typed(line), says=self.without_typed(says or line)[:4000], read=list(self.read))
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
                self.note_typed(one)
                if isinstance(one, str) and one:
                    self.in_fields.add(one)
                if self.plan.get("heard") and isinstance(one, str) and one.strip() and len(typed) < MOST_TYPED and one not in typed:
                    typed.append(one)

    def note_addresses(self, value):
        """What stands behind the question marks of the addresses that the pages have given to the script. A link of the site
        itself carries it, so it was not typed by anybody."""
        if isinstance(value, dict):
            if "guid" not in value:
                for one in value.values():
                    self.note_addresses(one)
        elif isinstance(value, (list, tuple)):
            for one in value:
                self.note_addresses(one)
        elif isinstance(value, str) and "?" in value and len(value) < 500_000 and len(self.of_the_site) < 5000:
            from urllib.parse import unquote_plus

            for one in re.findall(r"""[?&][^=&#?"'\\\s]+=([^&#"'\\\s<>]+)""", value):
                self.of_the_site.update((one, unquote_plus(one)))

    def was_given(self, value):
        """What a page has given to the script."""
        if OURS.get():
            return
        self.note_addresses(value)
        if self.hold:
            self.read_down(value)

    def note_typed(self, one):
        if isinstance(one, str) and len(one) > 2 and one not in self.of_the_site and one not in sys.argv and one not in self.source:
            self.ever_typed.add(one)

    def write_down_places(self, params):
        """The words with which the script finds its way. An address can carry a key behind its question mark, or a password in front."""
        if OURS.get():
            return
        places = self.report.setdefault("places", [])
        for one in (params.get("selector"), params.get("url")):
            if isinstance(one, str):
                if re.match(r"\w+://", one):
                    from urllib.parse import unquote_plus

                    for value in re.findall(r"[?&#][^=&#]*=([^&#]+)", one):
                        self.note_typed(value)
                        self.note_typed(unquote_plus(value))
                    one = re.sub(r"^(\w+://)[^/@]*@", r"\1", re.sub(r"(?s)[?#].*$", "", one))
                if len(places) < MOST_PLACES and len(one) < 1000 and one not in places:
                    places.append(one)

    def without_typed(self, text):
        import json
        from urllib.parse import quote, quote_plus

        secret = [one for one in self.ever_typed if not any(one in r for r in self.read)]
        for one in sorted({way(one) for one in secret for way in (str, quote, quote_plus, lambda s: quote(s, safe=""), lambda s: json.dumps(s)[1:-1])}, key=len, reverse=True):
            text = text.replace(one, "(typed)")
        return text

    def without_fields(self, shows):
        import json

        def is_typed(value):
            return any(value == one if len(one) < 3 else (one in value or json.dumps(one)[1:-1] in value) for one in self.in_fields)

        field = re.compile(r"^(\s*- (?:textbox|searchbox|combobox|spinbutton)\b[^\n]*?: )(.+)$", re.M)
        return field.sub(lambda m: m[1] + "(typed)" if is_typed(m[2]) else m[0], shows)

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
        # What the last one showed is read anew when another one comes.
        if self.telling is not None and self.telling.done():
            self.telling = None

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

        # While it is read the script can come to its end by itself. Then that waits for the same reading.
        if self.telling is None:
            self.telling = asyncio.ensure_future(self.read_the_last())
        await asyncio.shield(self.telling)

    async def find_own_places(self, page):
        """Code that the script runs in the page, or a program that reads the source of it, has places of its own. Which words of
        the script are such places is asked of the page: what finds an element there is one. As `hook.ts` does it."""
        import asyncio

        if page.is_closed() or page.url == "about:blank" or not re.search(r"\bevaluate|eval_on_selector|querySelector|BeautifulSoup|selectolax|lxml", self.source):
            return
        places = self.report.setdefault("places", [])
        words = [w for w in dict.fromkeys(texts_in(self.source)) if len(w) <= 200 and re.fullmatch(r"""[\w\s#.\[\]="'():>~+*,^$|-]+""", w) and re.search("[A-Za-z]", w) and w not in places]

        async def ask(w):
            one = '[name="%s"]' % w
            if re.match("[A-Za-z]", w):
                one = "%s, .%s, #%s, [%s], %s" % (w, w, w, w, one)
            try:
                if await ask_inside(ask_inside(page.locator, "css=" + (one if re.fullmatch(r"[\w-]+", w) else w)).count) and len(places) < MOST_PLACES and w not in places:
                    places.append(w)
            except Exception:
                pass

        ours = OURS.set(True)
        try:
            await asyncio.wait_for(asyncio.gather(*(ask(w) for w in words[:200])), 2)
        except Exception:
            pass
        finally:
            OURS.reset(ours)

    def take_words(self, shows):
        """So are the words of the script that the page shows, such as the name of a column that it looks for."""
        places = self.report.setdefault("places", [])
        for w in dict.fromkeys(one.strip() for one in texts_in(self.source)):
            if 2 < len(w) <= 200 and len(places) < MOST_PLACES and w not in places and stands_in(shows, w):
                places.append(w)

    async def on_the_way(self, look):
        """On the way through its pages a script waits a few seconds for this in all. One that goes through hundreds of large
        pages would wait for minutes, and they are all of one kind. At the end the last page is looked at in any case."""
        import time

        if self.left_for_looking <= 0:
            return False
        began = time.monotonic()
        try:
            await look()
        except Exception:
            pass
        self.left_for_looking -= time.monotonic() - began
        return True

    async def before_closing(self, page):
        """The script can have looked at it with words that nobody else has heard, and it may be its last one."""
        import asyncio

        if not page.is_closed():
            is_last = not any(p is not page and not p.is_closed() for p in self.pages)
            seen = await self.on_the_way(self.look if is_last else lambda: self.find_own_places(page))
            if is_last and not seen:
                # What an earlier page showed is not what this one did.
                shows, ours = "", OURS.set(True)
                try:
                    shows = await asyncio.wait_for(ask_inside(ask_inside(page.locator, "body").inner_text, timeout=1000), 2)
                except Exception:
                    pass
                finally:
                    OURS.reset(ours)
                self.report["page"] = {"url": self.without_typed(page.url), "title": "", "shows": self.without_typed(shows[:12_000])}

    async def read_the_last(self):
        import asyncio

        if self.coming:
            await asyncio.wait(set(self.coming), timeout=1)
        page = next((p for p in reversed(self.pages) if not p.is_closed()), None)
        if page:
            shows, title = "", ""
            await self.find_own_places(page)
            ours = OURS.set(True)
            try:
                title = await asyncio.wait_for(page.title(), 2)
                seen = await asyncio.wait_for(ask_inside(ask_inside(page.locator, "body").aria_snapshot, timeout=4000), 5)
                # What somebody has typed into a field for passwords is shown by no browser, and by this neither.
                fields = ask_inside(page.locator, "input[type=password]")
                for unseen in await asyncio.wait_for(ask_inside(fields.evaluate_all, "(all) => all.map((e) => e.value).filter(Boolean)"), 2):
                    seen = seen.replace(unseen, "(typed)")
                shows = seen
            except Exception:
                pass
            shows = self.without_typed(self.without_fields(shows))
            self.report["page"] = {"url": self.without_typed(page.url), "title": self.without_typed(title), "shows": shows[:12_000]}
            self.take_words(shows[:12_000])
            OURS.reset(ours)
        self.save()


class Lent:
    """
    The browser in which the person is signed in. A program of webrail holds its lock, lends the sign-ins that the browser
    has forgotten and takes them home. It is spoken to through its own two pipes, so no port into that browser is open.
    """

    def __init__(self, plan, headless):
        import json
        import subprocess

        # The script does not see the plan, and the lender needs to know which other sites the script works at.
        told = {**os.environ, "WEBRAIL_WRAP_PLAN": json.dumps({"also": plan.get("also") or [], "waitsMs": plan["waitsMs"]})}
        self.program = subprocess.Popen([*plan["lend"], plan["site"], "headless" if headless in (None, True) else "window", *(["trial"] if plan.get("hold") else [])], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=told)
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
        import asyncio

        self.context, self.watch, self.cookies, self.is_home = context, watch, None, False
        self.written, self.ways, self.seen = {}, {}, {}
        self.is_telling, self.is_more = False, False

        async def tell():
            try:
                # What comes while this is told is told after it.
                while self.is_more and not self.is_home:
                    self.is_more = False
                    try:
                        self.cookies = await ask_inside(context.cookies)
                        await self.look()
                        if not self.is_home:
                            await self.take_in({"cookies": self.cookies, "visits": self.visits})
                    except Exception:
                        pass
                    # Some pages write something down all the time.
                    if self.is_more:
                        await asyncio.sleep(0.1)
            finally:
                self.is_telling = False

        def news():
            self.is_more = True
            if not self.is_telling and not self.is_home:
                self.is_telling = True
                context._loop.create_task(tell())

        self.news = news
        context.on("response", lambda r: news() if r.request.resource_type in ("document", "xhr", "fetch") else None)
        if self.seeds:
            context.on("page", lambda page: context._loop.create_task(self.hears(page)))

    async def hears(self, page):
        try:
            await self.way_to(page)
        except Exception:
            pass

    @property
    def visits(self):
        """What the pages have written last for this visit, and whose that is."""
        return [[origin, {key: value}] for (origin, key), (value, _) in self.written.items()]

    async def hear(self, number, cdp):
        """The browser says it at the moment when a page writes something down: also when that comes after the answer that
        brought it, in a frame, or in a tab that is gone or somewhere else a moment later. Of every key the last writing of a
        page counts, in whatever tab. What webrail itself puts into a tab is none. `WrittenForVisit` does the same."""
        giving = set()
        # What this tab had last of each, given or written.
        had = {}

        def origin_of(event):
            store = (event or {}).get("storageId") or {}
            origin = store.get("securityOrigin") or (store.get("storageKey") or "").rstrip("/")
            return origin if not store.get("isLocalStorage") and origin in (self.seeds or {}) else None

        def wrote(event):
            origin = origin_of(event)
            if origin and event["key"] == GIVES:
                giving.add(origin)
            elif origin:
                name, value = (origin, event["key"]), event["newValue"]
                put_back = had.get(name) == value
                had[name] = value
                self.sees(name, value)
                # A page that takes something out and puts the same in again has nothing newer than another tab was given since.
                if origin in giving or (put_back and self.written.get(name, (None, number))[1] != number):
                    return
                self.written[name] = (value, number)
                self.news()

        def took(event):
            # A page that takes its own writing back has not given anything new.
            origin = origin_of(event)
            if origin and event.get("key") == GIVES:
                giving.discard(origin)
                return
            for name, (_, by) in list(self.written.items()):
                if origin == name[0] and by == number and event.get("key", name[1]) == name[1]:
                    del self.written[name]

        cdp.on("DOMStorage.domStorageItemAdded", wrote)
        cdp.on("DOMStorage.domStorageItemUpdated", wrote)
        cdp.on("DOMStorage.domStorageItemRemoved", took)
        cdp.on("DOMStorage.domStorageItemsCleared", took)
        await ask_inside(cdp.send, "DOMStorage.enable")
        # What was written before anybody listened, as in a window that the site has opened. What nobody has seen yet is newer.
        try:
            tree = await ask_inside(cdp.send, "Page.getFrameTree")
            origin = tree["frameTree"]["frame"]["securityOrigin"]
            if origin in (self.seeds or {}):
                kept = await ask_inside(cdp.send, "DOMStorage.getDOMStorageItems", {"storageId": {"securityOrigin": origin, "isLocalStorage": False}})
                for key, value in kept["entries"]:
                    name = (origin, key)
                    if key == GIVES or name in had:
                        continue
                    had[name] = value
                    if name in self.written and value in self.seen.get(name, []):
                        continue
                    self.sees(name, value)
                    self.written[name] = (value, number)
                    self.news()
        except Exception:
            pass

    def sees(self, name, value):
        known = self.seen.setdefault(name, [])
        if value not in known:
            # Some pages write something down all the time.
            self.seen[name] = [*known[-49:], value]

    async def way_to(self, page):
        """The way to a tab. It goes beside Playwright's own ways, which count as something that the script does."""
        if page not in self.ways:
            cdp = await ask_inside(self.context.new_cdp_session, page)
            if page in self.ways:
                return self.ways[page]
            tab = self.ways[page] = {"cdp": cdp, "waiting": {}, "had": set()}
            await self.hear(len(self.ways), cdp)

            async def take(identifier):
                try:
                    await ask_inside(cdp.send, "Page.removeScriptToEvaluateOnNewDocument", {"identifier": identifier})
                except Exception:
                    pass

            def arrived(event):
                # What is lent it gets once for each address. When somebody signs out there, the next page finds nothing any more.
                origin = ((event or {}).get("frame") or {}).get("securityOrigin")
                identifier = tab["waiting"].pop(origin, None)
                if identifier is not None:
                    tab["had"].add(origin)
                    self.context._loop.create_task(take(identifier))

            tab["take"] = take
            cdp.on("Page.frameNavigated", arrived)
            await ask_inside(cdp.send, "Page.enable")
        return self.ways[page]

    async def give(self, page):
        """What a site keeps for one visit, for a tab that has not been there yet."""
        if not self.seeds or self.is_home:
            return
        try:
            tab = await self.way_to(page)
            for origin, source in self.seeds.items():
                if origin in tab["had"]:
                    continue
                old = tab["waiting"].get(origin)
                added = await ask_inside(tab["cdp"].send, "Page.addScriptToEvaluateOnNewDocument", {"source": source})
                tab["waiting"][origin] = added["identifier"]
                if old is not None:
                    await tab["take"](old)
        except Exception:
            pass

    async def look(self):
        """Every tab is heard, also one that the site has opened, and what they have said until now has arrived."""
        import asyncio

        for page in self.context.pages if self.seeds else []:
            try:
                await asyncio.wait_for(ask_inside((await self.way_to(page))["cdp"].send, "DOMStorage.enable"), 1)
            except Exception:
                pass

    async def take_in(self, what):
        """Something else of webrail may have got a newer key from the site meanwhile. The script goes on with that one,
        unless the site has just given it one as well."""
        said = self.ask(what)
        if said.get("add") and not self.is_home:
            keys = ("name", "domain", "path")
            values = lambda all: {tuple(c.get(k) for k in keys): c["value"] for c in all}
            now, told = values(await ask_inside(self.context.cookies)), values(what["cookies"])
            add = [c for c in said["add"] if now.get(tuple(c.get(k) for k in keys)) == told.get(tuple(c.get(k) for k in keys))]
            if add:
                await ask_inside(self.context.add_cookies, add)
        return said

    async def freshen(self, page):
        """Each tab has a storage of its own, and the site may have given a new sign-in since the first one was opened. So a
        tab gets the newest when it goes somewhere for the first time."""
        if not self.seeds or self.is_home or page not in self.context.pages:
            return
        try:
            way = await self.way_to(page)
            # It has been everywhere, so there is nothing that it could still be given anew.
            if way["had"] and not way["waiting"]:
                return
            self.cookies = await ask_inside(self.context.cookies)
            await self.look()
            self.seeds = (await self.take_in({"cookies": self.cookies, "visits": self.visits, "isNewTab": True})).get("tab") or self.seeds
            await self.give(page)
        except Exception:
            pass

    async def stay_open(self):
        """This browser ends with its last page, and the one that the script has asked for does not."""
        if not self.is_home and len(self.context.pages) <= 1:
            try:
                await ask_inside(self.context.new_page)
            except Exception:
                pass

    async def go_home(self):
        if self.is_home:
            return
        await self.watch.look()
        try:
            self.cookies = await ask_inside(self.context.cookies)
            await self.look()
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
                self.ask({"cookies": self.cookies, "visits": self.visits, "end": True})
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


# What makes it the browser that the sites know. All else is as the script wants it.
ITS_OWN = ("user_data_dir", "headless", "channel", "executable_path", "chromium_sandbox", "args", "ignore_default_args", "env", "proxy", "user_agent")


def options_of(start, how, wanted):
    import inspect

    # A browser with a folder takes nearly all that a context takes, but no sign-in of the script's own.
    known = inspect.signature(start).parameters
    said = {name: value for name, value in wanted.items() if value is not None and name in known and name not in ITS_OWN}
    own = {name: value for name, value in how.items() if not (name == "viewport" and said.get("no_viewport"))}
    return {**own, **said}


def opening(watch, kind, start, lent, wanted):
    """The steps of opening it, for both forms of Playwright. Each `yield` is something to wait for."""
    context = None
    try:
        watch.is_opening = True
        context = yield start(kind, lent.how["dir"], **options_of(start, lent.how["options"], wanted))
        page = context.pages[0] if context.pages else (yield context.new_page())
        yield from wait_out_proofs(context, page, lent.how["dir"])
        for url in lent.how["first"]:
            try:
                yield page.goto(url, wait_until="commit", timeout=5000)
            except Exception:
                pass
        given = lent.ask({"cookies": (yield context.cookies())})
        if given["add"]:
            yield context.add_cookies(given["add"])
        lent.seeds = given.get("tab")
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
    yield lent.give(page._impl_obj)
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


class Shape:
    """What a script can also open with `with`."""

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        await self.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def as_own(context, first, close, go):
    """The browser of the person in the shape of a browser. A script that opens a context of its own would be a stranger
    there again, so it gets this one each time."""
    unused = [first]

    def page():
        return unused.pop() if unused else (yield context.new_page())

    def nothing():
        return
        yield

    class Own(Shape):
        def __getattr__(self, name):
            return getattr(context, name)

        def new_page(self):
            return go(page())

        def close(self, **_):
            return go(nothing())

    own = Own()

    class Opened:
        contexts = [own]

        def new_page(self, **_):
            return own.new_page()

        def new_context(self, **_):
            def it():
                return own
                yield

            return go(it())

        def close(self, **_):
            return close()

    return Opened()


def as_browser(kind, lent, opened, go, hold):
    """The same before it is open. That is done with the first context, for only then the script says what its pages are
    like: the address they begin with, their size, their language. `opened` has the steps of it, and `go` takes steps."""
    first, left = [], []

    def once(wanted):
        if not first:
            first.append(hold(go(opened(wanted))))
        return first[0]

    def page(wanted):
        browser = yield once(wanted)
        return (yield browser.new_page(**wanted))

    def context(wanted):
        browser = yield once(wanted)
        return (yield browser.new_context(**wanted))

    def closing(how):
        is_first = not left
        left.append(True)
        if first:
            browser = yield first[0]
            yield browser.close(**how)
        elif is_first:
            yield lent.end

    class Browser(Shape):
        browser_type = kind
        version = ""

        @property
        def contexts(self):
            browser = first[0] if first else None
            if hasattr(browser, "done"):
                browser = browser.result() if browser.done() else None
            return browser.contexts if browser else []

        def is_connected(self):
            return not left

        def new_page(self, **k):
            return go(page(k))

        def new_context(self, **k):
            return go(context(k))

        def close(self, **k):
            return go(closing(k))

        def on(self, *_):
            pass

        once = remove_listener = on

    return Browser()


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
            if name in ACTS and not OURS.get():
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
            if isinstance(params, dict) and type(owner).__name__ in ("Frame", "ElementHandle"):
                careful(watch.write_down_places, False)(params)
            if name not in ACTS and type(owner).__name__ == "WebSocketRoute":
                if name == "connect":
                    watch.looked[owner.url] = watch.looked.get(owner.url, 0) + 1
                elif name == "sendToServer" and careful(watch.socket_says)(owner, params):
                    raise RuntimeError("it stays here")
            asked = real(self, owner, name, params, *a, **k)
            if type(owner).__name__ in ("Frame", "ElementHandle", "JSHandle", "Page"):
                answer = answer_of(asked)
                if watch.hold or hasattr(answer, "add_done_callback"):
                    answer.add_done_callback(lambda f: f.cancelled() or f.exception() or careful(watch.was_given, False)(f.result()))
            return asked

        setattr(kind, named, tell)

    def frames_go(module):
        go = module.Frame.goto

        async def goto(self, *a, **k):
            page = self._page
            if page and self == page.main_frame:
                if not watch.is_opening:
                    await watch.on_the_way(lambda: watch.find_own_places(page))
                for lent in watch.lent:
                    await lent.freshen(page)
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

        close, new = module.BrowserContext.close, module.BrowserContext.new_page

        @functools.wraps(new)
        async def new_page(self, *a, **k):
            page = await new(self, *a, **k)
            for lent in watch.lent:
                if lent.context == self:
                    await lent.give(page)
            return page

        module.BrowserContext.new_page = new_page

        @functools.wraps(close)
        async def closed(self, *a, **k):
            await watch.while_closing(None, close(self, *a, **k))

        module.BrowserContext.close = closed

    def pages_close(module):
        close = module.Page.close

        async def closed(self, *a, **k):
            for lent in watch.lent:
                if lent.context == self.context:
                    await lent.stay_open()
            try:
                await watch.before_closing(self)
            except Exception:
                pass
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
                # Better a script that is nobody there than one that does not run. But see `notThere` in hook.ts.
                watch.report["notSignedIn"] = str(err) or type(err).__name__
                if plan.get("inUse") and not watch.report.get("signedIn") and str(err).startswith("PROFILE_IN_USE"):
                    raise RuntimeError(plan["inUse"]) from None

            def turns(self):
                """Goes through steps, in the form of Playwright that the script uses."""
                return in_turn_waiting if is_async else lambda steps: in_turn(steps, self._sync)

            def hold(opened):
                """What is awaited by several at once."""
                if not is_async:
                    return opened
                import asyncio

                return asyncio.ensure_future(opened)

            def browser(self, a, k):
                if not is_ours(self):
                    return (yield launch(self, *a, **k))
                try:
                    lent = yield lambda: Lent(plan, k.get("headless"))
                except Exception as err:
                    not_ours(err)
                    return (yield launch(self, *a, **k))

                def opened(wanted):
                    try:
                        context, page, go_home = yield from opening(watch, self, start, lent, {**k, **wanted})
                    except Exception as err:
                        not_ours(err)
                        return (yield launch(self, *a, **k))
                    return as_own(context, page, closer(self, go_home), turns(self))

                return as_browser(self, lent, opened, turns(self), hold)

            def with_folder(self, a, k):
                if is_ours(self):
                    try:
                        lent = yield lambda: Lent(plan, k.get("headless"))
                        context, _, go_home = yield from opening(watch, self, start, lent, k)
                        context.close = closer(self, go_home)
                        return context
                    except Exception as err:
                        not_ours(err)
                return (yield start(self, *a, **k))

            def patched(steps):
                if is_async:

                    async def later(self, *a, **k):
                        return await in_turn_waiting(steps(self, a, k))

                    return later
                return lambda self, *a, **k: in_turn(steps(self, a, k), self._sync)

            kind.launch, kind.launch_persistent_context = patched(browser), patched(with_folder)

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
            watch.report["error"] = watch.without_typed("".join([*traceback.format_exception_only(kind, err), *traceback.format_exception(kind, err, trace)]))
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
