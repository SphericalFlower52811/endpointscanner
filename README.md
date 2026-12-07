# EndpointScanner: Website Endpoint Scanner and Rate Limit Tester (Version 7.6.1)

**Source code at: [EndpointScanner Repository](https://github.com/SphericalFlower52811/endpointscanner)**

The dev branch hosts new features that may not be the full update, main branch will only contain stable updates to install.

**Note: endpoints and paths in this documentation mean the same thing.**

A fast automated website reconnaissance tool for red teaming in cybersecurity that extracts paths, endpoints, files, subdomains, and even external links from modern websites. Automated IDOR and broken access control vulnerability testing through replacing variables with 1 in endpoints/paths. Has a built in rate limit tester that can test on any endpoint with 4 HTTP methods, and can bypass simple WAFs/captchas and SPAs.

## Navigation

- [**How it works**](#how-it-works)
- [**All flags**](#tool-flags)
- [**Installation**](#installation)
- [**Example Commands**](#example-commands)
- [**Release Notes**](#release-notes)
- [**Legal Disclaimer**](#legal-disclaimer)

**Feel free to contact me at [sphericalflower@gmail.com](mailto:sphericalflower52811@gmail.com) to ask for help on how to use the tool or to leave feedback.**

## How it works

- Uses curl_cffi to bypass simple captchas via TLS/JA3 fingerperint impersonation
- Uses playwright-stealth browser instead of usual Playwright to remove giveaways in the browser. (more details about playwright near the bottom of the README)
- Scans extra map files like `robots.txt` and `sitemap.xml` for more paths
- Uses a fake path to test which are real paths and which are shells. (websites like SPAs give a lot of trouble to current tools)
- Scrapes all JavaScript, HTML and XML files to find paths in the website.
- Has a hardcoded set of paths that should never exist in a website to test. (e.g. .env.local, .git/config)
- Differentiates paths by website endpoints, assets, redirects etc. if the `-so` flag is passed
- Replaces {example} variables in paths with a custom string to be able to test the paths, and can also test for broken access control.
- Checks server uptime and prints out JS Stack of the website (these are extra details, a flag, `-ed`, is needed to show the extra details.)
- Has a rate limit tester by sending `n` number requests to a certain endpoint with 4 HTTP methods, custom headers, body, variable in request body.

## Tool flags

All passable flags for the tool:

| Flag                        | Short Form | Description                                                                                                                                                                                                                                                                    |
| :-------------------------- | :--------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `target`                    | `NIL`      | URL                                                                                                                                                                                                                                                                            |
| `--ratelimit`               | `-r`       | Number of requests to send during the rate limit test. Default is 100.                                                                                                                                                                                                         |
| `--ratelimit-type`          | `-rt`      | HTTP Method to use for the rate limit test. Defaults to GET.                                                                                                                                                                                                                   |
| `--ratelimit-body`          | `-rb`      | Payload data to send in request to use for POST, PATCH and PUT requests. If the custom payload contains double quotes, please use single quotes instead of double quotes to pass this flag.                                                                                    |
| `--ratelimit-var`           | `-rv`      | Variable in payload data (e.g. {X}) to use.                                                                                                                                                                                                                                    |
| `--force`                   | `NIL`      | Mandatory flag to pass if doing a rate limit test with over 2500 requests using a non-GET HTTP method. Has no short form flag.                                                                                                                                                 |
| `--testpath`                | `-t`       | Endpoint to test for rate limiting.                                                                                                                                                                                                                                            |
| `--show-404s`               | `-s`       | Show endpoints tested that returned a 404 or an SPA shell for sorted output.                                                                                                                                                                                                   |
| `--disable-structure-files` | `-ds`      | Disable scanning of site structure files (robots, sitemaps, manifests, etc.)                                                                                                                                                                                                   |
| `--show-media`              | `-m`       | Include assets/media like images and fonts and videos in scan results for sorted output.                                                                                                                                                                                       |
| `--show-prog`               | `-sp`      | Print endpoints to the terminal one by one in real-time as they are found. Warning: Progress will show duplicate paths if endpoints are defined multiple times in the code. Use the flag -nd to remove duplicates from progress. Results will not contain duplicates.          |
| `--output-file`             | `-o`       | Save formatted results directly to a local text file.                                                                                                                                                                                                                          |
| `--disable-og`              | `-do`      | Disable code from showing the original endpoint with variables. Keeps output tidier. Will NOT remove original tag from progress if the --show-prog flag is present.                                                                                                            |
| `--tidy`                    | `-ti`      | Script will not show where it got extra endpoints from, and will not show if it is a client side route and requires login, or react shell. Will also not show if an endpoint is a potential service.                                                                           |
| `--tidy-all`                | `-ta`      | Flags --disable-og and --tidy combsined.                                                                                                                                                                                                                                       |
| `--extra-details`           | `-ed`      | Print out extra info that may not be directly related to the endpoints                                                                                                                                                                                                         |
| `--only-original`           | `-oo`      | Only show the original version of the flag instead of it being replaced with a 1. Will also affect show prog.                                                                                                                                                                  |
| `--show-source`             | `-ss`      | Print the source of each endpoint during progress, like printing out which file it found the endpoint from.                                                                                                                                                                    |
| `--scan-timeout`            | `-st`      | Stop scan completely after given number of minutes and print/save any results found in that time window. Will leave unsorted endpoints in a section labelled 'UNSORTED', and will leave out sensitive endpoints. Will NOT interrupt rate limiting test.                        |
| `--sort-output`             | `-so`      | Sort out endpoints.                                                                                                                                                                                                                                                            |
| `--ratelimit-header`        | `-rh`      | Custom headers. Must be seperated by a pipe(\|), or newlines. Example use: Cookies: {ExampleCookie: example} \| Accept: application/json, text/plain, \*/\*. If the custom header contains double quotes, please use single quotes instead of double quotes to pass this flag. |
| `--no-duplicate-prog`       | `-nd`      | If --show-progress is passed, duplicate endpoints in progress will not be shown.                                                                                                                                                                                               |
| `--local`                   | `-l`       | Necessary flag if the site being tested on is a local site like a localhost or 127.0.0.1:port.                                                                                                                                                                                 |
| `--no-detect-captcha`       | `-ndc`     | Flag to disable captcha detection function, in case it returns false positives and did not actually get blocked but thinks it did.                                                                                                                                             |
| `--external-script-loader`  | `-esl`     | Add external domains used for loading script files into the website itself so that their code files will also be scanned for endpoints.                                                                                                                                        |
| `--all-esl-protocol`        | `-aep`     | Flag to automatically add https/http to every single external script loader that is not defined at the start. Does nothing if -esl is not passed.                                                                                                                              |
| `--extra-header`            | `-eH`      | Add extra headers you want for the website like cookies or authorization etc. Also applies to rate limit test even if -orlt is passed.                                                                                                                                         |
| `--no-headless`             | `-nh`      | Playwright browser used will not be headless, serves as a debug function.                                                                                                                                                                                                      |
| `--test-sensitive-endpoint` | `-tse`     | Flag to test sensitive endpoints (e.g. .env.local).                                                                                                                                                                                                                            |
| `--still-show-invalid`      | `-ssi`     | Show endpoints that were flagged as invalid.                                                                                                                                                                                                                                   |
| `--only-ratelimit-test`     | `-orlt`    | Make the scanner only test for rate limiting.                                                                                                                                                                                                                                  |
| `--ratelimit-await-time`    | `-rat`     | Adjust rate limiting test await time for small or extremely large request quantities. Default is 50. Time is in seconds.                                                                                                                                                       |
| `--pipeable`                | `-p`       | Make the tool pipeable by automatically passing other arguments.                                                                                                                                                                                                               |
| `--path-sub`                | `-ps`      | Change the default path normalization replacement from 1 to a custom string.                                                                                                                                                                                                   |
| `--only-subd`               | `-os`      | Make the tool only output subdomains.                                                                                                                                                                                                                                          |
| `--only-external`           | `-ox`      | Make the tool only output external links.                                                                                                                                                                                                                                      |
| `--only-endpoints`          | `-oe`      | Make the tool only output endpoints. Does not include assets, services/apis.                                                                                                                                                                                                   |
| `--depth`                   | `-de`      | How deep the recursive scanning for both js and xml files can go. Defaults to infinite.                                                                                                                                                                                        |
| `--parse-zip`               | `-pz`      | Allow the tool to expand .zip and .gz files (e.g. sitemap.xml.gz) and scrape from them.                                                                                                                                                                                        |
| `--no-auto-input`           | `-nai`     | Disable automatic input after a set amount of time.                                                                                                                                                                                                                            |
| `--filter-out-more`         | `-fm`      | Filter out more unhelpful results like w3.org or schema.org                                                                                                                                                                                                                    |
| `--no-headless-browser`     | `-nhb`     | Script will not use the headless browser at all, and use a request instead to get the html body.                                                                                                                                                                               |
| `--auto-input-time`         | `-ait`     | Customise amount of time taken for automatic input if you don't answer in seconds. Default 90 seconds.                                                                                                                                                                         |
| `--concurrency`             | `-c`       | Concurrent requests for async, default 75.                                                                                                                                                                                                                                     |
| `--spa`                     | `-spa`     | skip crawling website pages as all pages are the same in SPAs.                                                                                                                                                                                                                 |
| `--html-crawl-limit`        | `-hcl`     | Max HTML pages to crawl. Default 500, set higher for bigger websites                                                                                                                                                                                                           |
| `--categorised-raw-output`  | `-cro`     | categorise raw output into endpoints, subdomains and external links.                                                                                                                                                                                                           |
| `--json`                    | `-json`    | output as JSON format.                                                                                                                                                                                                                                                         |
| `--compact-json`            | `-cjson`   | compact json output                                                                                                                                                                                                                                                            |

## Installation

You can install EndpointScanner via PyPI.

### Installation via PyPI (or pip)

#### Main Package

You MUST have python 3.9 or above to use this tool!
To install the official [endpointscanner Python package](https://pypi.org/project/endpointscanner/):

##### Command for MacOS/Linux:

```bash
pip install endpointscanner
```

##### Command for Windows Command Prompt:

```text
pip install endpointscanner
```

#### Playwright Installation

After that, install chromium on playwright (playwright will be installed when you install endpointscanner):

##### Command for MacOS/Linux:

```bash
playwright install chromium
```

##### Command for Windows Command Prompt:

```text
py -m playwright install chromium
```

## Example Commands

Example command to run to scan a site (show inaccessible endpoints, show assets, show progress as it finds endpoints, and show files that it got endpoints from):

```bash
endpointscanner https://example.com -s -m -sp -ss
```

Example command to run to test a site (Assuming you are testing 5000 requests and creating 5k accounts)

```bash
endpointscanner example.com -r 5000 -t /signup -rt POST -rb '{"username":"ExampleUser{X}", "pass":"ExamplePassword"}' -rv '{X}' --force -rh 'POST /signup HTTP/2
Host: example.com
Cookie: clearedcaptcha=true
User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:151.0) Gecko/20100101 Firefox/151.0
Accept: application/json, text/plain, */*
Accept-Language: en-US,en;q=0.9
Prefer: safe
Accept-Encoding: gzip, deflate, br
Content-Type: application/json
Content-Length: 60
Origin: https://example.com
Referer: https://example.com/
Sec-Fetch-Dest: empty
Sec-Fetch-Mode: cors
Sec-Fetch-Site: same-origin
Priority: u=0
Te: trailers'
```

Example command to only show the original endpoint without adjusting the variable and output to a file:

```bash
endpointscanner example.com -oo -o examplescan.txt
```

## Release notes

### New features in update 7.6.1

- `.map` files are added into sensitive endpoints
- Added request and fetch to regex instead of just href, path, to, and http methods
- Improved regex
- Fixed bug where paths would not have url parameters
- Made script remove redundant `./` in paths, like example.com/./example as it is just example.com/example.
- EndpointScanner now scans every page it finds in the website, not just code files. Can be disabled in SPAs via the `-spa` flag
- `openapi.json` and `swagger.json` are considered structure files and will be scanned for endpoints by default
- removed `COMPARISON.md` because im too lazy to maintain the benchmark
- Print time taken when scraping is finished
- Added JSON output.
- Asynchronous scanning

### Bug Fixes/Code improvements

#### 7.6

- Fixed bug where invalidated endpoints would not start with the target domain
- Fixed bug where structure files like robots.txt would have false positives, as scanner did not check if it was a false positive
- Fixed bug where scraper would not scrape paths like "./admin"

#### 7.6.1

- Improved scraping to properly find external links and target paths

## Plans for next version and the future

Version 7.7:

- properly checking sensitive endpoints
- Scanning all subdomains of websites

## Weaknesses

- On Server-Side Rendered websites like PHP websites, there are literally no frontend code files for EndpointScanner to scan hence it will fail on those types of websites. (Keep in mind EndpointScanner is still top-tier when it comes to the modern web)
- If there is a login page, the script will either show that all of the pages require login, or label all of them as 403 (if sorting is enabled).
- If there are shells (e.g. React SPA shells) in the page, it may give false positives for sensitive endpoints. If you see sensitive endpoints in the scan, they may not actually be exposed on the website if the website has a shell. (E.g. .gitignore, .env.local). This will be fixed in update 7.7

ai assisted code btw

# Legal Disclaimer

Note that this tool is strictly meant for **authorised** testing and security research. Running this script on websites where you are not permitted to do so can result in legal action. The author of this script assumes no responsibility for any misuse or legal consequences from running this script. Ensure you have received permission from the owner of the target website before performing tests or scans on their website.
