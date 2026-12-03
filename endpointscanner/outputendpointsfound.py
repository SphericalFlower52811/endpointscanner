'''
Output all the sorted endpoints, or output the raw results into the terminal and into a text file (if applicable)
'''
from .filtersort import filter_endpoints
import json
import sys
def display_and_save_results(
    args, show_dead, target,
    results_200, results_services, results_ext, results_subd,
    results_frameworks, results_30x, results_protected,
    results_assets, results_dead, unsorted,
    assets_suffix, dead_suffix, invalidated_suffix,
    all_scanned_sources,
    unsorted_paths, invalidated_count,
    invalidated_endpoints, time_taken
):
    what_to_output = filter_endpoints(
        args, target, results_ext, results_subd, results_200, results_services, 
        results_assets, results_frameworks, results_30x, results_protected, 
        results_dead, invalidated_endpoints, unsorted_paths
        )
    if what_to_output:
        if args.json:
            payload = {
                "info":{
                    "target": target,
                    "time_taken": round(time_taken, 2),
                    "sort_output": args.sort_output,
                },
                "endpoints":what_to_output["endpoints"],
                "subdomains":what_to_output["subd"],
                "external_links":what_to_output["ext"],
            }
            if args.show_source:
                payload["files_scanned"] = sorted(set(all_scanned_sources))
            print()
            if args.output_file:
                try:
                    with open(args.output_file, 'w', encoding='utf-8') as jsonf:
                        if args.compact_json:
                            jsonf.write(json.dumps(payload, separators=(',', ':')))
                        else:
                            jsonf.write(json.dumps(payload, indent=2))
                    if not args.pipeable:
                        print(f"Results successfully written to {args.output_file}")
                except Exception as e:
                    print(f"Failed to write file: {e}")

            else:
                if args.compact_json:
                    print(json.dumps(payload, separators=(',', ':')))
                else:
                    print(json.dumps(payload, indent=2))
        else:
            if not args.pipeable:
                print()
                stuff_to_output = ""
                if args.only_endpoints: 
                    stuff_to_output += "Endpoints"
                    if args.only_external:
                        stuff_to_output += " + External links"
                    if args.only_subd:
                        stuff_to_output += " + Subdomains"
                elif args.only_external:
                    stuff_to_output += "External links"
                    if args.only_subd:
                        stuff_to_output += " + Subdomains"
                else:
                    stuff_to_output += "Subdomains"
                if args.categorised_raw_output:
                    print(f"Total {stuff_to_output}: {len(what_to_output["endpoints"]) + len(what_to_output["subd"]) + len(what_to_output["ext"])}")
                else:
                    print(f"Total {stuff_to_output}: {len(what_to_output)}")
            if args.categorised_raw_output:
                if args.only_endpoints and what_to_output["endpoints"]:
                    print("\n---- ENDPOINTS ----")
                    print("\n".join(f"  {p}" for p in what_to_output["endpoints"]))
                if args.only_subd and what_to_output["subd"]:
                    print("\n---- SUBDOMAINS ----")
                    print("\n".join(f"  {p}" for p in what_to_output["subd"]))
                if args.only_external and what_to_output["ext"]:
                    print("\n---- EXTERNAL LINKS ----")
                    print("\n".join(f"  {p}" for p in what_to_output["ext"]))
                if args.still_show_invalid:
                    if invalidated_endpoints:
                        print("\n----INVALIDATED (-ssi passed)----")
                        print("\n".join(f"  {p}" for p in invalidated_endpoints))
                if args.show_source:
                    print(f"\n\n----Files Scanned----")
                    if all_scanned_sources: print("\n".join(f" - {f}" for f in sorted(set(all_scanned_sources))))
                if args.output_file:
                    try:
                        with open(args.output_file, 'w', encoding='utf-8') as crof:
                            if args.only_endpoints and what_to_output["endpoints"]:
                                crof.write("\n---- ENDPOINTS ----\n")
                                crof.write("\n".join(f"  {p}" for p in what_to_output["endpoints"]) + "\n")
                            if args.only_subd and what_to_output["subd"]:
                                crof.write("\n---- SUBDOMAINS ----\n")
                                crof.write("\n".join(f"  {p}" for p in what_to_output["subd"]) + "\n")
                            if args.only_external and what_to_output["ext"]:
                                crof.write("\n---- EXTERNAL LINKS ----\n")
                                crof.write("\n".join(f"  {p}" for p in what_to_output["ext"]) + "\n")
                            if args.still_show_invalid:
                                crof.write("\n----Invalidated (-ssi passed)----\n")
                                crof.write("\n".join(f"  {p}" for p in invalidated_endpoints) + "\n")
                            if args.show_source:
                                crof.write(f"\n\n----Files Scanned----\n")
                                if all_scanned_sources: crof.write("\n".join(f" - {f}" for f in sorted(set(all_scanned_sources))))
                        if not args.pipeable:
                            print(f"\nRaw results successfully written to '{args.output_file}'!")
                    except Exception as e:
                        if not args.pipeable: print(f'\nFailed to write raw results to file: {e}')
            else:
                print()
                print("\n".join(f" {p}" for p in what_to_output))
                if args.output_file:
                    try:
                        with open(args.output_file, 'w', encoding='utf-8') as fi:
                            if not args.pipeable:
                                fi.write('----Raw Results----\n\n')
                            if what_to_output:
                                fi.write("\n".join(what_to_output) + "\n")
                            if args.still_show_invalid:
                                if not args.pipeable: fi.write('----Invalidated (-ssi passed)----\n\n')
                                fi.write("\n".join(f"  {p}" for p in invalidated_endpoints) + "\n")
                                
                            if args.show_source:
                                fi.write(f"\n\n----Files Scanned----\n")
                                if all_scanned_sources: fi.write("\n".join(f" - {f}" for f in sorted(set(all_scanned_sources))) + "\n")
                            if not args.pipeable:
                                if invalidated_count > 0:
                                    fi.write(f"\nInvalidated Endpoints: {invalidated_count}{invalidated_suffix}" + "\n")
                        if not args.pipeable:
                            print(f"\nRaw results successfully written to '{args.output_file}'!")
                    except Exception as e:
                        if not args.pipeable: print(f'\nFailed to write raw results to file: {e}')
    else:
        if not results_assets:
            assets_suffix = ""
        if not results_dead and not results_protected and not args.disable_sensitive_endpoint and not args.pipeable:
            dead_suffix = "\nWARNING: There should never be no inaccessble paths on a website.\nThis is most likely a false positive a fault on the script's end.\nReport this to the owner of the script immediately, whether it has found endpoints or not, and what site the script has been tested on."
        if not invalidated_endpoints:
            invalidated_suffix = ""
        if not args.raw_output:
            if args.json:
                payload = {
                    "info":{
                        "target": target,
                        "time_taken": round(time_taken, 2),
                        "sort_output": args.sort_output,
                    },
                    "results_200": results_200,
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
                print()
                if args.show_source:
                    payload["files_scanned"] = sorted(set(all_scanned_sources))
                if args.output_file:
                    try:
                        with open(args.output_file, 'w', encoding='utf-8') as jsonf:
                            if args.compact_json:
                                jsonf.write(json.dumps(payload, separators=(',', ':')))
                            else:
                                jsonf.write(json.dumps(payload, indent=2))
                        if not args.pipeable:
                            print(f"Results successfully written to {args.output_file}")
                    except Exception as e:
                        print(f"Failed to write file: {e}")
    
                else:
                    if args.compact_json:
                        print(json.dumps(payload, separators=(',', ':')))
                    else:
                        print(json.dumps(payload, indent=2))
            else:
                if results_200:
                    print("\n---- ENDPOINTS FOUND ----")
                    print("\n".join(f"  {p}" for p in results_200))
                else:
                    print("\n----NO ENDPOINTS FOUND----")

                if results_protected:
                    print("\n----PROTECTED ENDPOINTS----")
                    print("\n".join(f"  {p}" for p in results_protected))
                else:
                    print("\n----NO PROTECTED ENDPOINTS----")
                    
                if results_services:
                    print("\n----SERVICES/APIS USED----")
                    print("\n".join(f"  {p}" for p in results_services))
                else:
                    print("\n----NO SERVICES/APIS FOUND----")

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
                else:
                    pass
                    
                if show_dead:
                    if results_dead:
                        print("\n---- INACCESSIBLE ----")
                        print("\n".join(f"  {p}" for p in results_dead))
                    else:
                        print("\n---- NONE INACCESSIBLE ----")
                        print()
                    
                if args.still_show_invalid:
                    if invalidated_endpoints:
                        print("\n----INVALIDATED (-ssi passed)----")
                        print("\n".join(f"  {p}" for p in invalidated_endpoints))
                        
                if unsorted:
                    print("\n----UNSORTED (Scan timed out)----")
                    print("\n".join(f"  {p}" for p in unsorted))
                else:
                    if args.scan_timeout:
                        if not args.pipeable:
                            print("\nAll paths sorted out.")
                
                
                print(f"\n--- Scan Summary ---")
                summary_report = (
                    f"Total Accessible Pages: {len(results_200)}\n"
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
                    if all_scanned_sources: print("\n".join(f" - {f}" for f in sorted(set(all_scanned_sources))))
                        
                if args.output_file:
                    try:
                        with open(args.output_file, 'w', encoding='utf-8') as f:
                            f.write(f"=== Endpointscanner results for {target} ===\n\n")

                            if results_200:
                                f.write("---- ENDPOINTS FOUND ----\n")
                                f.write("\n".join(f"  {p}" for p in results_200) + "\n")
                            else: 
                                f.write("  ----NO ENDPOINTS FOUND----\n")

                            if results_protected:
                                f.write("\n----PROTECTED ENDPOINTS----\n")
                                f.write("\n".join(f"  {p}" for p in results_protected) + "\n")
                            else:
                                f.write("\n----NO PROTECTED ENDPOINTS----\n")

                            if results_services:
                                f.write("\n----SERVICES/APIS USED----\n")
                                f.write("\n".join(f"  {p}" for p in results_services) + "\n")
                            else: 
                                f.write("  ----NO SERVICES/APIS FOUND----\n")
                            
                            if results_ext:
                                f.write("\n----EXTERNAL LINKS----\n")
                                f.write("\n".join(f"  {p}" for p in results_ext) + "\n")
                            else: 
                                f.write("  ----NO EXTERNAL LINKS FOUND----\n")

                            if results_subd:
                                f.write("\n----SUBDOMAINS----")
                                f.write("\n".join(f"  {p}" for p in results_subd) + "\n")
                            else:
                                f.write("\n----NO SUBDOMAINS FOUND----\n")
                            
                            if results_frameworks:
                                f.write("\n----SOURCE CODE/FILES----\n")
                                f.write("\n".join(f"  {p}" for p in results_frameworks) + "\n")
                            else: 
                                f.write("----NO SOURCE CODE/FILES FOUND----\n")
                            
                            if results_30x:
                                f.write("\n\n---- REDIRECTS (301/302/307) ----\n")
                                f.write("\n".join(f"  {p}" for p in results_30x) + "\n")
                            else: 
                                f.write("  ----NO REDIRECTS FOUND----\n")

                            if args.show_assets:
                                if results_assets:
                                    f.write("\n----WEBSITE ASSETS----\n")
                                    f.write("\n".join(f"  {p}" for p in results_assets) + "\n")
                                else: 
                                    f.write("  ----NO WEBSITE ASSETS FOUND----\n")

                            if args.show_404s:                      
                                if results_dead:
                                    f.write("\n---- INACCESSIBLE (Confirmed 404/403) ----\n")
                                    f.write("\n".join(f"  {p}" for p in results_dead) + "\n")
                                else: 
                                    f.write("  ----NONE INACCESSIBLE 404/403----\n")
                            if args.still_show_invalid:
                                if invalidated_endpoints:
                                    f.write("\n----INVALIDATED (-ssi passed)----")
                                    f.write("\n".join(f"  {p}" for p in invalidated_endpoints) + "\n")
                                    
                            if unsorted:
                                f.write("\n----UNSORTED (Scan timed out)----\n")
                                f.write("\n".join(f"  {p}" for p in unsorted) + "\n")
                            else:
                                if args.scan_timeout:
                                    if not args.pipeable:
                                        f.write("All paths sorted out.\n")

                            f.write(f"\n--- Scan Summary ---\n")
                            f.write(summary_report)
                            if unsorted:
                                f.write(f"Total Unsorted: {len(unsorted)}")
                                
                            if args.show_source:
                                f.write(f"\n\n----Files Scanned----\n")
                                if all_scanned_sources: f.write("\n".join(f" - {f}" for f in sorted(set(all_scanned_sources))) + "\n")
                            
                        print(f"\nResults successfully written to '{args.output_file}'!")
                    except Exception as e:
                        print(f"\nFailed to write file: {e}")

        else:
            if not args.pipeable:
                print("\nEndpoints will not be sorted. Sensitive endpoints like '.git/config' will be automatically skipped.\n")
                print('----Raw Results----\n')
            clean_found_paths = [p for p in unsorted_paths]
            if clean_found_paths:
                print("\n".join(clean_found_paths))
            if args.still_show_invalid:
                if not args.pipeable: print('----Invalidated (-ssi passed)----\n')
                print("\n".join(invalidated_endpoints))
                
            if args.show_source:
                print(f"\n\n----Files Scanned----")
                if all_scanned_sources: print("\n".join(f" - {f}" for f in sorted(set(all_scanned_sources))))

            if not args.pipeable:
                if invalidated_count > 0:
                    print(f"\nInvalidated Endpoints: {invalidated_count}{invalidated_suffix}")
            if args.output_file:
                try:
                    with open(args.output_file, 'w', encoding='utf-8') as fi:
                        if not args.pipeable:
                            fi.write('----Raw Results----\n\n')
                        if clean_found_paths:
                            fi.write("\n".join(clean_found_paths) + "\n")
                        if args.still_show_invalid:
                            if not args.pipeable: fi.write('----Invalidated (-ssi passed)----\n\n')
                            fi.write("\n".join(f"  {p}" for p in invalidated_endpoints) + "\n")
                            
                        if args.show_source:
                            fi.write(f"\n\n----Files Scanned----\n")
                            if all_scanned_sources: fi.write("\n".join(f" - {f}" for f in sorted(set(all_scanned_sources))) + "\n")
                        if not args.pipeable:
                            if invalidated_count > 0:
                                fi.write(f"\nInvalidated Endpoints: {invalidated_count}{invalidated_suffix}" + "\n")
                    if not args.pipeable:
                        print(f"\nRaw results successfully written to '{args.output_file}'")
                except Exception as e:
                    if not args.pipeable: print(f'\nFailed to write raw results to file: {e}')
