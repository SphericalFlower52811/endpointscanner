'''
filtersort.py
sort endpoints into categories like 200 OK, 404 or protected etc.
filter endpoints based off flags like -op, -oa, -ox, -os
'''

import time
from difflib import SequenceMatcher
from curl_cffi import requests
from urllib.parse import urlparse, urljoin, unquote
from .miscfuncs import checktime
import asyncio
import re


API_METHODS = {"POST", "PUT", "PATCH", "DELETE", "QUERY"}
KNOWN_HTTP_METHODS = {
    "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT", "QUERY"
}
SKIP_METHOD_PROBE_EXTS = (
    '.html', '.htm', '.php', '.asp', '.aspx', '.jsp', '.shtml',
    '.js', '.mjs', '.cjs', '.css', '.wxs',
    '.png', '.jpg', '.jpeg', '.svg', '.webp', '.gif', '.ico',
    '.woff', '.woff2', '.ttf', '.swf', '.mp4', '.mp3', '.avif', '.webm', '.wav',
    '.map', '.json', '.txt', '.xml', '.rss', '.atom', '.rels', '.wasm',
    '.pdf', '.zip', '.gz', '.md'
)
IGNORED_SCHEMES = (
    "mailto:", "tel:", "sms:", "facetime:", "callto:", "sip:", "about:", "intent:"
)


def is_ignored_scheme(value):
    clean = (value or "").strip().lower()
    return clean.startswith(IGNORED_SCHEMES)


def _is_non_probeable_file(route_or_url):
    clean = (route_or_url or "").split("?", 1)[0].split("#", 1)[0].lower()
    return clean.endswith(SKIP_METHOD_PROBE_EXTS)


def _get_hint_methods(js_method_hints, *keys):
    if not js_method_hints:
        return []
    for k in keys:
        if k and k in js_method_hints and js_method_hints[k]:
            return list(js_method_hints[k])
    return []


def _store_hint_methods(js_method_hints, methods, *keys):
    if js_method_hints is None or not methods:
        return []
    cleaned = []
    for m in methods:
        verb = str(m).upper().strip()
        if verb in KNOWN_HTTP_METHODS and verb not in cleaned:
            cleaned.append(verb)
    if not cleaned:
        return []
    for k in keys:
        if not k:
            continue
        existing = js_method_hints.get(k, [])
        merged = list(existing)
        for verb in cleaned:
            if verb not in merged:
                merged.append(verb)
        js_method_hints[k] = merged
    return cleaned


def _parse_methods_from_headers(headers):
    if not headers:
        return []
    found = []
    for header_name in ("Allow", "Access-Control-Allow-Methods"):
        raw_val = headers.get(header_name) or headers.get(header_name.lower()) or ""
        for part in raw_val.split(","):
            verb = part.strip().upper()
            if verb in KNOWN_HTTP_METHODS and verb not in found:
                found.append(verb)
    return found


async def _probe_options_methods(session, probe_url, timeout=3.5):
    try:
        resp = await session.options(
            probe_url,
            allow_redirects=False,
            timeout=timeout
        )
        methods = _parse_methods_from_headers(getattr(resp, "headers", None))
        if methods:
            return methods
        if getattr(resp, "status_code", None) == 405:
            return _parse_methods_from_headers(getattr(resp, "headers", None))
    except Exception:
        return []
    return []


async def test_path_worker(
    path, semaphore, options_semaphore, session, args, target, home_content, shell_content,
    disallowed_url_chars, media_extensions, framework_extensions, service_markers, api_markers,
    discovered_in_js, results_ext, results_subd, results_200, results_services, results_api,
    results_assets, results_frameworks, results_30x, results_protected, results_dead,
    invalidated_endpoints, invalidated_count_wrapper, time_state, time_lock,
    unsorted, found_paths, js_method_hints=None
):
    async with semaphore:
        if time_state.get('stop_triggered'):
            return
        if args.scan_timeout:
            async with time_lock:
                if not time_state.get('stop_triggered'):
                    ts, new_checktime_status = checktime(
                        time_state['start_time'],
                        args.scan_timeout,
                        time_state['status'],
                        (not args.no_auto_input),
                        time_state['autoinput_timeout']
                    )
                    time_state['status'] = new_checktime_status

                    if ts == "STOP":
                        time_state['stop_triggered'] = True
                        current_idx = sorted(found_paths).index(path)
                        for unverified in sorted(found_paths)[current_idx:]:
                            unverified_display = discovered_in_js.get(
                                urlparse(unverified).path if "://" in unverified else unverified,
                                unverified
                            )
                            if unverified_display.startswith('/'):
                                unverified_display = f"{target}{unverified_display}"
                            if unverified_display not in unsorted:
                                unsorted.append(unverified_display)
                        return
                    elif ts == "EXTEND":
                        time_state['start_time'] = time.perf_counter()
                        args.scan_timeout = 5.0  # 5 minutes more extension

        if time_state.get('stop_triggered'):
            return

        relative_key = (
            urlparse(path).path + (f"?{urlparse(path).query}" if urlparse(path).query else "")
        ) if "://" in path else path
        display_path = discovered_in_js.get(relative_key, discovered_in_js.get(path, path))
        if display_path.startswith('/'):
            display_path = urljoin(target, display_path)

        # take away original if disable-og flag is active
        pure_path = display_path.split(" [Original:")[0]
        if pure_path.strip() in ["/", "//", "///", "/.", "/..", "/...", "/./", "/ "]:
            return

        decoded_path = unquote(pure_path)
        if any(c in decoded_path for c in disallowed_url_chars) or (
            re.fullmatch(r'/[^\w]*', pure_path) and pure_path != '/'
        ):
            invalidated_count_wrapper['count'] += 1
            if display_path not in invalidated_endpoints:
                if display_path.startswith('/'):
                    display_path = f"{target}{display_path}"
                invalidated_endpoints.append(display_path)
            return

        if args.only_original and " [Original: " in display_path:
            display_path = display_path.split(" [Original: ")[1].rstrip(']')
        elif args.disable_og and " [Original:" in display_path:
            display_path = display_path.split(" [Original:")[0]
        if display_path.startswith('/'):
            display_path = urljoin(target, display_path)

        if is_ignored_scheme(path) or is_ignored_scheme(display_path):
            return

        try:

            parsed_path = urlparse(path)
            target_domain = urlparse(target).netloc

            def get_base(domain):
                parts = domain.split('.')
                return ".".join(parts[-2:]) if len(parts) > 1 else domain

            is_external = parsed_path.netloc and get_base(parsed_path.netloc) != get_base(target_domain)

            if is_external:
                if "." not in pure_path:
                    return
                while display_path.startswith('/'):
                    display_path = display_path.lstrip('/')
                results_ext.append(display_path)
                return

            request_route = path
            if "://" in path and parsed_path.netloc == target_domain:
                internal_route = parsed_path.path
                if parsed_path.query:
                    internal_route += f"?{parsed_path.query}"
                request_route = internal_route if internal_route.startswith('/') else '/' + internal_route
                if display_path.strip() in ["/", "//", "///", "/.", "/..", "/...", "/./"]:
                    return
            elif parsed_path.netloc and parsed_path.netloc != target_domain:
                while display_path.startswith('/'):
                    display_path = display_path.lstrip('/')
                results_subd.append(display_path)
                return

            probe_url = urljoin(target, request_route)
            lower_route = request_route.lower()
            is_media_asset = lower_route.endswith(media_extensions)
            is_framework_asset = any(lower_route.endswith(ext) for ext in framework_extensions)
            is_non_probeable = is_media_asset or is_framework_asset or _is_non_probeable_file(request_route) or _is_non_probeable_file(display_path)

            existing_methods = _get_hint_methods(js_method_hints, display_path, request_route, relative_key, path)
            if args.path_method and not existing_methods and not is_non_probeable:
                async with options_semaphore:
                    probed = await _probe_options_methods(session, probe_url)
                    if probed:
                        existing_methods = _store_hint_methods(
                            js_method_hints, probed, display_path, request_route, relative_key, path
                        )

            r = await session.get(
                probe_url,
                allow_redirects=False,
                timeout=5
            )

            content_type = r.headers.get("Content-Type", "").lower()

            is_shell = False
            if shell_content and "text/html" in content_type and r.status_code == 200:
                if SequenceMatcher(None, r.text, shell_content).quick_ratio() > 0.95:
                    is_shell = True

            is_home_redirect = False
            if home_content and "text/html" in content_type and r.status_code == 200:
                home_len = len(home_content)
                current_len = len(r.text)

                max_len = max(1, current_len, home_len)
                percent_diff = (abs(current_len - home_len) / max_len) * 100

                if percent_diff <= 3.5:
                    threshold = 0.95 if home_len > 3000 else 0.92
                    similarity_score = SequenceMatcher(None, r.text, home_content).quick_ratio()

                    if r.text == home_content or similarity_score > threshold:
                        is_home_redirect = True

            has_api_method = any(m in API_METHODS for m in existing_methods)
            is_api_path = any(marker in lower_route for marker in api_markers) or has_api_method
            is_machine_path = any(marker in lower_route for marker in service_markers)

            if r.status_code == 404:
                results_dead.append(f"404 Not Found: {display_path}")
                return

            # Check API routes before protected status buckets (401/403/407)
            if r.status_code in (401, 403, 407):
                status_tag = f" [Status {r.status_code}]" if not args.tidy else ""
                if is_api_path:
                    results_api.append(f"{display_path}{status_tag}")
                else:
                    results_protected.append(f"{display_path}{status_tag}")
                return

            if r.status_code in [200, 304, 405]:  # 304 got me
                statag = ""  # status tag
                is_transport = any(p in lower_route for p in ["socket.io", "engine.io", "/rpc"])

                if (is_shell or is_home_redirect) and (is_framework_asset or is_media_asset or "." in request_route) and not is_transport:
                    if not args.tidy:
                        results_dead.append(f"404 Not Found (React Shell): {display_path}{statag}")
                    else:
                        results_dead.append(f"404 Not Found: {display_path}{statag}")
                    return

                if (is_shell or is_home_redirect) and not is_transport and not is_framework_asset and not is_media_asset:
                    if is_api_path:
                        results_api.append(f"{display_path}{statag}")
                    elif request_route in discovered_in_js:
                        if not args.tidy:
                            results_200.append(f"{display_path}{statag} [Client-Side Route, Requires Login]")
                        else:
                            results_200.append(f"{display_path}{statag}")
                    else:
                        if not args.tidy:
                            results_dead.append(f"404 Not Found (React Shell): {display_path}{statag}")
                        else:
                            results_dead.append(f"404 Not Found: {display_path}{statag}")

                elif is_api_path:
                    results_api.append(f"{display_path}{statag}")

                elif is_machine_path:
                    results_services.append(f"{display_path}{statag}")

                else:
                    if "text/html" in content_type and not ((is_shell or is_home_redirect) and (is_framework_asset or "." in request_route)):
                        if not args.tidy:
                            results_200.append(f"{display_path}{statag} [Access no matter what]")
                        else:
                            results_200.append(f"{display_path}{statag}")
                    elif is_media_asset:
                        results_assets.append(f"{display_path}{statag}")
                    elif is_framework_asset:
                        if is_shell or is_home_redirect:
                            if not args.tidy:
                                results_dead.append(f"404 Not Found (React Shell): {display_path}{statag}")
                            else:
                                results_dead.append(f"404 Not Found: {display_path}{statag}")
                        else:
                            results_frameworks.append(f"{display_path}{statag}")
                    else:
                        if not args.tidy:
                            results_frameworks.append(f"{display_path}{statag} [Non-Standard File]")
                        else:
                            results_frameworks.append(f"{display_path}{statag}")

            elif r.status_code == 400:
                if is_framework_asset:
                    if not args.tidy:
                        results_frameworks.append(f"{display_path} [Asset Error - 400]")
                    else:
                        results_frameworks.append(f"{display_path}")
                elif is_api_path:
                    if not args.tidy:
                        results_api.append(f"{display_path} [Status 400]")
                    else:
                        results_api.append(f"{display_path}")
                elif "." in path or "/" in path:
                    if not args.tidy:
                        results_services.append(f"{display_path} [Potential Service/API - 400]")
                    else:
                        results_services.append(f"{display_path}")
                elif is_machine_path:
                    results_services.append(f"{display_path}")  # cuz socket
                else:
                    results_dead.append(f"400 Bad Request: {display_path}")

            elif str(r.status_code).startswith('3'):
                results_30x.append(f"{display_path} -> {r.headers.get('Location')}")

            elif r.status_code == 500 or str(r.status_code).startswith('5'):
                tag = f" [Crashed: {r.status_code}]" if not args.tidy else ""
                if is_api_path:
                    results_api.append(f"{display_path}{tag}")
                else:
                    results_200.append(f"{display_path}{tag}")

            else:
                if is_api_path:
                    results_api.append(f"{display_path}")
                else:
                    results_200.append(f"{display_path}")

        except Exception:
            return


def sort_endpoints(
    args, target, S_HEADER, session_cookies, impersonate_settings, shell_content,
    disallowed_url_chars, autoinput_timeout, found_paths, discovered_in_js,
    start_test_time, checktimestatusalready,
    results_ext, results_subd, results_200, results_services, results_api, results_assets,
    results_frameworks, results_30x, results_protected, results_dead, unsorted, unsorted_paths,
    invalidated_endpoints, invalidated_count, js_method_hints=None
):
    if not args.raw_output:
        try:
            home_res = requests.get(
                target, headers=S_HEADER, cookies=session_cookies,
                timeout=5, allow_redirects=False, impersonate=impersonate_settings
            )
            home_content = home_res.text if home_res.status_code == 200 else ""
        except Exception:
            home_content = ""

        media_extensions = (
            '.png', '.jpg', '.jpeg', '.svg', '.webp', '.gif', '.ico', '.woff',
            '.woff2', '.ttf', '.swf', '.mp4', '.mp3', '.avif', '.webm', '.wav'
        )
        framework_extensions = (
            '.js', '.css', '.json', '.txt', '.xml', '.map', '.rels', '.md', '.wasm', '.wxs'
        )
        service_markers = [
            "socket.io", "engine.io", "/rpc", "/actuator", "/swagger", "/rest/", "/ws", "/metrics"
        ]
        api_markers = ["/api", "/webhook", "/graphql"]

        invalidated_count_wrapper = {'count': invalidated_count}
        time_state = {
            'start_time': start_test_time,
            'status': checktimestatusalready,
            'autoinput_timeout': autoinput_timeout,
            'stop_triggered': False
        }

        async def sort_paths():
            time_lock = asyncio.Lock()
            async with requests.AsyncSession(
                headers=S_HEADER,
                cookies=session_cookies,
                impersonate=impersonate_settings,
                max_clients=100
            ) as session:
                semaphore = asyncio.Semaphore(40)
                options_semaphore = asyncio.Semaphore(15)
                tasks = [
                    test_path_worker(
                        path, semaphore, options_semaphore, session, args, target, home_content, shell_content,
                        disallowed_url_chars, media_extensions, framework_extensions, service_markers, api_markers,
                        discovered_in_js, results_ext, results_subd, results_200, results_services, results_api,
                        results_assets, results_frameworks, results_30x, results_protected, results_dead,
                        invalidated_endpoints, invalidated_count_wrapper, time_state, time_lock,
                        unsorted, found_paths, js_method_hints=js_method_hints
                    ) for path in sorted(found_paths)
                ]
                await asyncio.gather(*tasks)

        asyncio.run(sort_paths())
        invalidated_count = invalidated_count_wrapper['count']
        start_test_time = time_state['start_time']
        checktimestatusalready = time_state['status']
    else:
        # UNSORTED_PATHS IS FOR RAW OUTPUT FLAG. FOR UNSORTED AFTER SCAN TIMEOUT IT IS THE 'UNSORTED' LIST.
        for path in sorted(found_paths):
            relative_key = (
                urlparse(path).path + (f"?{urlparse(path).query}" if urlparse(path).query else "")
            ) if "://" in path else path
            display_path = discovered_in_js.get(relative_key, discovered_in_js.get(path, path))

            pure_path = display_path.split(" [Original:")[0]
            if pure_path.strip() in ["/", "//", "///", "/.", "/..", "/...", "/./", "/ "]:
                continue
            decoded_path = unquote(pure_path)
            if any(c in decoded_path for c in disallowed_url_chars) or (
                re.fullmatch(r'/[^\w]*', pure_path) and pure_path != '/'
            ):
                invalidated_count += 1
                if display_path not in invalidated_endpoints:
                    if display_path.startswith('/'):
                        display_path = f"{target}{display_path}"
                    invalidated_endpoints.append(display_path)
                continue
            if args.only_original and " [Original: " in display_path:
                display_path = display_path.split(" [Original: ")[1].rstrip(']')
            elif args.disable_og and " [Original:" in display_path:
                display_path = display_path.split(" [Original:")[0]

            if display_path.startswith('/'):
                display_path = urljoin(target, display_path)

            if is_ignored_scheme(path) or is_ignored_scheme(display_path):
                continue
            unsorted_paths.append(display_path)


    return start_test_time, checktimestatusalready, invalidated_count


def filter_endpoints(
    args, target, results_ext, results_subd, results_200, results_services, results_api,
    results_assets, results_frameworks, results_30x, results_protected,
    results_dead, invalidated_endpoints, unsorted_paths
):
    if not (args.only_paths or args.only_subd or args.only_external or args.only_api) and not args.categorised_raw_output:
        return None
    if not (args.only_paths or args.only_subd or args.only_external or args.only_api):
        args.only_paths, args.only_subd, args.only_external, args.only_api = True, True, True, True

    api_markers = ["/api", "/webhook", "/graphql"]
    all_endpoints = []

    def get_base(domain):
        parts = domain.split('.')
        return ".".join(parts[-2:]) if len(parts) > 1 else domain

    if args.raw_output:
        target_netloc = urlparse(target if "://" in target else f"https://{target}").netloc.lower()
        raw_ext, raw_subd, raw_endpoints = [], [], []
        for path in unsorted_paths:
            if is_ignored_scheme(path):
                continue
            try:

                parsed_path = urlparse(path)
                if not parsed_path.netloc:
                    full_url = f"{target}{path}"
                    if any(marker in path.lower() for marker in api_markers):
                        results_api.append(full_url)
                    else:
                        raw_endpoints.append(full_url)
                    continue

                asset_domain = parsed_path.netloc.lower()
                is_external = get_base(asset_domain) != get_base(target_netloc)

                if is_external:
                    raw_ext.append(path)
                elif asset_domain != target_netloc:
                    raw_subd.append(path)
                else:
                    if any(marker in path.lower() for marker in api_markers):
                        results_api.append(path)
                    else:
                        raw_endpoints.append(path)
            except Exception:
                if any(marker in path.lower() for marker in api_markers):
                    results_api.append(path)
                else:
                    raw_endpoints.append(path)

        results_200.extend(raw_endpoints)
        results_ext.extend(raw_ext)
        results_subd.extend(raw_subd)

    if args.only_external and not args.categorised_raw_output:
        all_endpoints.extend(results_ext)
    if args.only_subd and not args.categorised_raw_output:
        all_endpoints.extend(results_subd)
    if args.only_api and not args.categorised_raw_output:
        all_endpoints.extend(results_api)

    if args.only_paths:
        api_set = set(results_api)
        for bucket in (
            results_200,
            results_protected,
            results_services,
            results_frameworks,
            results_30x,
        ):
            all_endpoints.extend(item for item in bucket if item not in api_set)
        if args.show_media:
            all_endpoints.extend(item for item in results_assets if item not in api_set)
        if args.show_404s:
            all_endpoints.extend(item for item in results_dead if item not in api_set)
        if args.still_show_invalid:
            all_endpoints.extend(item for item in invalidated_endpoints if item not in api_set)

    if args.categorised_raw_output:
        return {
            "paths": sorted(list(set(all_endpoints))),
            "apis": sorted(list(set(results_api))),
            "subd": sorted(list(set(results_subd))),
            "ext": sorted(list(set(results_ext))),
        }
    else:
        return sorted(list(set(all_endpoints)))
