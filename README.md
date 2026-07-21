# ANISAS Module 1 - ASN & ISP Intelligence

A Vercel-ready passive intelligence dashboard. Enter a public IPv4 address to resolve its ASN, ISP metadata, BGP prefix context, public data provenance, and an optional public-reputation synopsis.

## Run locally

1. Install the Vercel CLI: `npm i -g vercel`
2. From this folder run: `vercel dev`
3. Open the local URL Vercel displays.

## Deploy to Vercel

1. Push this folder to a GitHub repository or run `vercel` from the folder.
2. In the Vercel project settings, add `VIRUSTOTAL_API_KEY` as an Environment Variable (optional but recommended).
3. Redeploy. The key is accessed only by the Python Vercel Function, `api/reputation.py`; it is never included in the browser bundle.

## Data sources and limitations

- `ipwho.is` supplies IP geolocation and ISP metadata.
- `BGPView` supplies public ASN and BGP prefix records.
- VirusTotal is optional, supplying a public reputation signal only.

The dashboard is passive and does not conduct port scans, host discovery, or network probing. Public WHOIS/RDAP contact data may vary by registry; the interface makes unavailable fields explicit rather than inventing them.
