'''
Output all the sorted endpoints, or output the raw results into the terminal and into a text file (if applicable)
'''
from urllib.parse import urlparse
from .filtersort import filter_endpoints
import json


def _get_methods_for_entry(entry, js_method_hints):
    if not js_method_hints or not entry:
        return []

    raw = entry.strip()
    base = raw.split(" [", 1)[0].split(" -> ", 1)[0].strip()

    candidates = [raw, base]
    if "://" in base:
        parsed = urlparse(base)
        rel = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        if rel:
            candidates.append(rel)
    elif base.startswith("/"):
        candidates.append(base)

    for key in candidates:
        if key and key in js_method_hints and js_method_hints[key]:
            return js_method_hints[key]

    return []

#this inflates line count haha
NON_METHOD_EXTS = (
    ".html",
    ".htm",
    ".php",
    ".asp",
    ".aspx",
    ".jsp",
    ".shtml",
    ".js",
    ".mjs",
    ".cjs",
    ".css",
    ".wxs",
    ".png",
    ".jpg",
    ".jpeg",
    ".svg",
    ".webp",
    ".gif",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".swf",
    ".mp4",
    ".mp3",
    ".avif",
    ".webm",
    ".wav",
    ".map",
    ".json",
    ".txt",
    ".xml",
    ".rss",
    ".atom",
    ".rels",
    ".wasm",
    ".pdf",
    ".zip",
    ".gz",
    ".md",
)


def _is_non_endpoint_file(entry):
    base = (entry or "").strip().split(" [", 1)[0].split(" -> ", 1)[0].strip()
    clean = base.split("?", 1)[0].split("#", 1)[0].lower()
    return clean.endswith(NON_METHOD_EXTS)


def format_method_tag(entry, args, js_method_hints):
    if _is_non_endpoint_file(entry):
        return ""
    methods = _get_methods_for_entry(entry, js_method_hints)
    if methods:
        return f" [Methods: {', '.join(methods)}]"
    if args.path_method:
        return " [Cannot find method]"
    return ""


def display_and_save_results(
    args, show_dead, target,
    results_200, results_services, results_api, results_ext, results_subd,
    results_frameworks, results_30x, results_protected,
    results_assets, results_dead, unsorted,
    assets_suffix, dead_suffix, invalidated_suffix,
    all_scanned_sources,
    unsorted_paths, invalidated_count,
    invalidated_endpoints, time_taken, js_method_hints=None
):
    what_to_output = filter_endpoints(
        args, target, results_ext, results_subd, results_200, results_services, results_api,
        results_assets, results_frameworks, results_30x, results_protected,
        results_dead, invalidated_endpoints, unsorted_paths
    )

    if what_to_output:
        if args.json:
            payload = {
                "info": {
                    "target": target,
                    "time_taken": round(time_taken, 2),
                    "sort_output": args.sort_output,
                },
                "endpoints": what_to_output["paths"],
                "apis": what_to_output["apis"],
                "subdomains": what_to_output["subd"],
                "external_links": what_to_output["ext"],
            }
            if args.show_source:
                payload["files_scanned"] = sorted(set(all_scanned_sources))
            formatted = (
                json.dumps(payload, separators=(',', ':'))
                if args.compact_json
                else json.dumps(payload, indent=2)
            )
            print()
            print(formatted)
            if args.output_file:
                try:
                    with open(args.output_file, 'w', encoding='utf-8') as jsonf:
                        jsonf.write(formatted)
                    if not args.pipeable:
                        print(f"Results successfully written to '{args.output_file}'!")
                except Exception as e:
                    print(f"Failed to write file: {e}")

        else:
            if not args.pipeable:
                print()
                parts = []
                if args.only_paths:
                    parts.append("Endpoints")
                if args.only_api:
                    parts.append("APIs")
                if args.only_external:
                    parts.append("External links")
                if args.only_subd:
                    parts.append("Subdomains")
                stuff_to_output = " + ".join(parts) if parts else "Results"

                if args.categorised_raw_output:
                    total_count = (
                        len(what_to_output["paths"])
                        + len(what_to_output["apis"])
                        + len(what_to_output["subd"])
                        + len(what_to_output["ext"])
                    )
                    print(f"Total {stuff_to_output}: {total_count}")
                else:
                    print(f"Total {stuff_to_output}: {len(what_to_output)}")

            if args.categorised_raw_output:
                if args.only_paths and what_to_output["paths"]:
                    print("\n----ENDPOINTS----")
                    print("\n".join(f"  {p}{format_method_tag(p, args, js_method_hints)}" for p in what_to_output["paths"]))
                if args.only_api and what_to_output["apis"]:
                    print("\n----APIS----")
                    print("\n".join(f"  {p}{format_method_tag(p, args, js_method_hints)}" for p in what_to_output["apis"]))
                if args.only_subd and what_to_output["subd"]:
                    print("\n----SUBDOMAINS----")
                    print("\n".join(f"  {p}" for p in what_to_output["subd"]))
                if args.only_external and what_to_output["ext"]:
                    print("\n----EXTERNAL LINKS----")
                    print("\n".join(f"  {p}" for p in what_to_output["ext"]))
                if args.still_show_invalid and invalidated_endpoints:
                    print("\n----INVALIDATED (-ssi passed)----")
                    print("\n".join(f"  {p}" for p in invalidated_endpoints))
                if args.show_source:
                    print("\n\n----Files Scanned----")
                    if all_scanned_sources:
                        print("\n".join(f" - {f}" for f in sorted(set(all_scanned_sources))))

                if args.output_file:
                    try:
                        with open(args.output_file, 'w', encoding='utf-8') as crof:
                            if args.only_paths and what_to_output["paths"]:
                                crof.write("\n----ENDPOINTS----\n")
                                crof.write("\n".join(f"  {p}{format_method_tag(p, args, js_method_hints)}" for p in what_to_output["paths"]) + "\n")
                            if args.only_api and what_to_output["apis"]:
                                crof.write("\n----APIS----\n")
                                crof.write("\n".join(f"  {p}{format_method_tag(p, args, js_method_hints)}" for p in what_to_output["apis"]) + "\n")
                            if args.only_subd and what_to_output["subd"]:
                                crof.write("\n----SUBDOMAINS----\n")
                                crof.write("\n".join(f"  {p}" for p in what_to_output["subd"]) + "\n")
                            if args.only_external and what_to_output["ext"]:
                                crof.write("\n----EXTERNAL LINKS----\n")
                                crof.write("\n".join(f"  {p}" for p in what_to_output["ext"]) + "\n")
                            if args.still_show_invalid and invalidated_endpoints:
                                crof.write("\n----INVALIDATED (-ssi passed)----\n")
                                crof.write("\n".join(f"  {p}" for p in invalidated_endpoints) + "\n")
                            if args.show_source:
                                crof.write("\n\n----Files Scanned----\n")
                                if all_scanned_sources:
                                    crof.write("\n".join(f" - {f}" for f in sorted(set(all_scanned_sources))) + "\n")
                        if not args.pipeable:
                            print(f"\nRaw results successfully written to '{args.output_file}'!")
                    except Exception as e:
                        if not args.pipeable:
                            print(f"\nFailed to write raw results to file: {e}")
            else:
                print()
                print("\n".join(f" {p}{format_method_tag(p, args, js_method_hints)}" for p in what_to_output))
                if args.output_file:
                    try:
                        with open(args.output_file, 'w', encoding='utf-8') as fi:
                            if not args.pipeable:
                                fi.write('----Raw Results----\n\n')
                            if what_to_output:
                                fi.write("\n".join(f"{p}{format_method_tag(p, args, js_method_hints)}" for p in what_to_output) + "\n")
                            if args.still_show_invalid and invalidated_endpoints:
                                if not args.pipeable:
                                    fi.write('----Invalidated (-ssi passed)----\n\n')
                                fi.write("\n".join(f"  {p}" for p in invalidated_endpoints) + "\n")
                            if args.show_source:
                                fi.write("\n\n----Files Scanned----\n")
                                if all_scanned_sources:
                                    fi.write("\n".join(f" - {f}" for f in sorted(set(all_scanned_sources))) + "\n")
                            if not args.pipeable and invalidated_count > 0:
                                fi.write(f"\nInvalidated Endpoints: {invalidated_count}{invalidated_suffix}\n")
                        if not args.pipeable:
                            print(f"\nRaw results successfully written to '{args.output_file}'!")
                    except Exception as e:
                        if not args.pipeable:
                            print(f"\nFailed to write raw results to file: {e}")
    else:
        if not results_assets:
            assets_suffix = ""
        if not results_dead and not results_protected and not args.disable_sensitive_endpoint and not args.pipeable:
            dead_suffix = (
                "\nWARNING: There should never be no inaccessble paths on a website.\n"
                "This is most likely a false positive a fault on the script's end.\n"
                "Report this to the owner of the script immediately, whether it has found endpoints or not, "
                "and what site the script has been tested on."
            )
        if not invalidated_endpoints:
            invalidated_suffix = ""

        if not args.raw_output:
            if args.json:
                payload = {
                    "info": {
                        "target": target,
                        "time_taken": round(time_taken, 2),
                        "sort_output": args.sort_output,
                    },
                    "endpoints": results_200,
                    "apis": results_api,
                    "results_protected": results_protected,
                    "services": results_services,
                    "code_files": results_frameworks,
                    "redirects": results_30x,
                    "media": results_assets,
                    "inaccessible": results_dead,
                    "subdomains": results_subd,
                    "external_links": results_ext,
                    "invalidated": invalidated_endpoints if args.still_show_invalid else []
                }
                if args.show_source:
                    payload["files_scanned"] = sorted(set(all_scanned_sources))
                formatted = (
                    json.dumps(payload, separators=(',', ':'))
                    if args.compact_json
                    else json.dumps(payload, indent=2)
                )
                print()
                if args.output_file:
                    try:
                        with open(args.output_file, 'w', encoding='utf-8') as jsonf:
                            jsonf.write(formatted)
                        if not args.pipeable:
                            print(f"Results successfully written to '{args.output_file}'!")
                    except Exception as e:
                        print(f"Failed to write file: {e}")
                else:
                    print(formatted)
            else:
                if results_200:
                    print("\n----ENDPOINTS----")
                    print("\n".join(f"  {p}{format_method_tag(p, args, js_method_hints)}" for p in results_200))
                else:
                    print("\n----NO ENDPOINTS FOUND----")

                if results_api:
                    print("\n----APIS----")
                    print("\n".join(f"  {p}{format_method_tag(p, args, js_method_hints)}" for p in results_api))
                else:
                    print("\n----NO APIS FOUND----")

                if results_protected:
                    print("\n----PROTECTED ENDPOINTS----")
                    print("\n".join(f"  {p}{format_method_tag(p, args, js_method_hints)}" for p in results_protected))
                else:
                    print("\n----NO PROTECTED ENDPOINTS----")

                if results_services:
                    print("\n----SERVICES----")
                    print("\n".join(f"  {p}" for p in results_services))
                else:
                    print("\n----NO SERVICES FOUND----")

                if results_frameworks:
                    print("\n----WEBSITE SOURCE CODE/FILES----")
                    print("\n".join(f"  {p}" for p in results_frameworks))
                else:
                    print("\n----NO WEBSITE SOURCE CODE/FILES FOUND----")

                if results_30x:
                    print("\n---- REDIRECTS ----")
                    print("\n".join(f"  {p}" for p in results_30x))
                else:
                    print("\n----NO REDIRECTS FOUND----")

                if results_subd:
                    print("\n----SUBDOMAINS----")
                    print("\n".join(f"  {p}" for p in results_subd))
                else:
                    print("\n----NO SUBDOMAINS FOUND----")

                if results_ext:
                    print("\n----EXTERNAL LINKS----")
                    print("\n".join(f"  {p}" for p in results_ext))
                else:
                    print("\n----NO EXTERNAL LINKS FOUND----")

                if args.show_assets:
                    if results_assets:
                        print("\n----WEBSITE MEDIA----")
                        print("\n".join(f"  {p}" for p in results_assets))
                    else:
                        print("\n----NO WEBSITE MEDIA FOUND----")

                if show_dead:
                    if results_dead:
                        print("\n---- INACCESSIBLE ----")
                        print("\n".join(f"  {p}" for p in results_dead))
                    else:
                        print("\n---- NONE INACCESSIBLE ----")
                        print()

                if args.still_show_invalid and invalidated_endpoints:
                    print("\n----INVALIDATED (-ssi passed)----")
                    print("\n".join(f"  {p}" for p in invalidated_endpoints))

                if unsorted:
                    print("\n----UNSORTED (Scan timed out)----")
                    print("\n".join(f"  {p}" for p in unsorted))
                elif args.scan_timeout and not args.pipeable:
                    print("\nAll paths sorted out.")

                print("\n--- Scan Summary ---")
                summary_report = (
                    f"Total Endpoints: {len(results_200)}\n"
                    f"Total APIs: {len(results_api)}\n"
                    f"Total Services: {len(results_services)}\n"
                    f"Total External References: {len(results_ext)}\n"
                    f"Total Source Code/Files: {len(results_frameworks)}\n"
                    f"Total Redirects: {len(results_30x)}\n"
                    f"Total Assets: {len(results_assets)}{assets_suffix}\n"
                    f"Total Inaccessible: {len(results_dead)}{dead_suffix}\n"
                    f"Invalidated Endpoints: {invalidated_count}{invalidated_suffix}\n"
                )
                print(summary_report)

                if unsorted:
                    print(f"Total Unsorted: {len(unsorted)}")

                if args.show_source:
                    print("\n----Files Scanned----")
                    if all_scanned_sources:
                        print("\n".join(f" - {f}" for f in sorted(set(all_scanned_sources))))

                if args.output_file:
                    try:
                        with open(args.output_file, 'w', encoding='utf-8') as f:
                            f.write(f"=== Endpointscanner results for {target} ===\n\n")

                            if results_200:
                                f.write("----ENDPOINTS----\n")
                                f.write("\n".join(f"  {p}{format_method_tag(p, args, js_method_hints)}" for p in results_200) + "\n")
                            else:
                                f.write("----NO ENDPOINTS FOUND----\n")

                            if results_api:
                                f.write("\n----APIS----\n")
                                f.write("\n".join(f"  {p}{format_method_tag(p, args, js_method_hints)}" for p in results_api) + "\n")
                            else:
                                f.write("\n----NO APIS FOUND----\n")

                            if results_protected:
                                f.write("\n----PROTECTED ENDPOINTS----\n")
                                f.write("\n".join(f"  {p}{format_method_tag(p, args, js_method_hints)}" for p in results_protected) + "\n")
                            else:
                                f.write("\n----NO PROTECTED ENDPOINTS----\n")

                            if results_services:
                                f.write("\n----SERVICES----\n")
                                f.write("\n".join(f"  {p}" for p in results_services) + "\n")
                            else:
                                f.write("\n----NO SERVICES FOUND----\n")

                            if results_ext:
                                f.write("\n----EXTERNAL LINKS----\n")
                                f.write("\n".join(f"  {p}" for p in results_ext) + "\n")
                            else:
                                f.write("\n----NO EXTERNAL LINKS FOUND----\n")

                            if results_subd:
                                f.write("\n----SUBDOMAINS----\n")
                                f.write("\n".join(f"  {p}" for p in results_subd) + "\n")
                            else:
                                f.write("\n----NO SUBDOMAINS FOUND----\n")

                            if results_frameworks:
                                f.write("\n----SOURCE CODE/FILES----\n")
                                f.write("\n".join(f"  {p}" for p in results_frameworks) + "\n")
                            else:
                                f.write("\n----NO SOURCE CODE/FILES FOUND----\n")

                            if results_30x:
                                f.write("\n----REDIRECTS (301/302/307)----\n")
                                f.write("\n".join(f"  {p}" for p in results_30x) + "\n")
                            else:
                                f.write("\n----NO REDIRECTS FOUND----\n")

                            if args.show_assets:
                                if results_assets:
                                    f.write("\n----WEBSITE ASSETS----\n")
                                    f.write("\n".join(f"  {p}" for p in results_assets) + "\n")
                                else:
                                    f.write("\n----NO WEBSITE ASSETS FOUND----\n")

                            if args.show_404s:
                                if results_dead:
                                    f.write("\n----INACCESSIBLE (Confirmed 404/403)----\n")
                                    f.write("\n".join(f"  {p}" for p in results_dead) + "\n")
                                else:
                                    f.write("\n----NONE INACCESSIBLE 404/403----\n")

                            if args.still_show_invalid and invalidated_endpoints:
                                f.write("\n----INVALIDATED (-ssi passed)----\n")
                                f.write("\n".join(f"  {p}" for p in invalidated_endpoints) + "\n")

                            if unsorted:
                                f.write("\n----UNSORTED (Scan timed out)----\n")
                                f.write("\n".join(f"  {p}" for p in unsorted) + "\n")
                            elif args.scan_timeout and not args.pipeable:
                                f.write("All paths sorted out.\n")

                            f.write("\n--- Scan Summary ---\n")
                            f.write(summary_report)
                            if unsorted:
                                f.write(f"Total Unsorted: {len(unsorted)}\n")

                            if args.show_source:
                                f.write("\n\n----Files Scanned----\n")
                                if all_scanned_sources:
                                    f.write("\n".join(f" - {f}" for f in sorted(set(all_scanned_sources))) + "\n")

                        print(f"\nResults successfully written to '{args.output_file}'!")
                    except Exception as e:
                        print(f"\nFailed to write file: {e}")

        else:
            if not args.pipeable:
                print("\nEndpoints will not be sorted. Sensitive endpoints like '.git/config' will be automatically skipped.\n")
                print('----Raw Results----\n')
            clean_found_paths = [p for p in unsorted_paths]
            if clean_found_paths:
                print(
                    "\n".join(
                        f"{p}{format_method_tag(p, args, js_method_hints)}"
                        for p in clean_found_paths
                    )
                )
            if args.still_show_invalid:
                if not args.pipeable:
                    print('\n----Invalidated (-ssi passed)----\n')
                print("\n".join(invalidated_endpoints))

            if args.show_source:
                print("\n\n----Files Scanned----")
                if all_scanned_sources:
                    print("\n".join(f" - {f}" for f in sorted(set(all_scanned_sources))))

            if not args.pipeable and invalidated_count > 0:
                print(f"\nInvalidated Endpoints: {invalidated_count}{invalidated_suffix}")

            if args.output_file:
                try:
                    with open(args.output_file, 'w', encoding='utf-8') as fi:
                        if not args.pipeable:
                            fi.write('----Raw Results----\n\n')
                        if clean_found_paths:
                            fi.write(
                                "\n".join(
                                    f"{p}{format_method_tag(p, args, js_method_hints)}"
                                    for p in clean_found_paths
                                )
                                + "\n"
                            )
                        if args.still_show_invalid:
                            if not args.pipeable:
                                fi.write('----Invalidated (-ssi passed)----\n\n')
                            fi.write("\n".join(f"  {p}" for p in invalidated_endpoints) + "\n")
                        if args.show_source:
                            fi.write("\n\n----Files Scanned----\n")
                            if all_scanned_sources:
                                fi.write("\n".join(f" - {f}" for f in sorted(set(all_scanned_sources))) + "\n")
                        if not args.pipeable and invalidated_count > 0:
                            fi.write(f"\nInvalidated Endpoints: {invalidated_count}{invalidated_suffix}\n")
                    if not args.pipeable:
                        print(f"\nRaw results successfully written to '{args.output_file}'!")
                except Exception as e:
                    if not args.pipeable:
                        print(f"\nFailed to write raw results to file: {e}")
