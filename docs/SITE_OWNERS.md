# Publish your site's actions for agents

If you run a website, you can tell agents how to use it properly: put one JSON file at
`https://your-site/.well-known/webrail.json`. `webrail` looks for it before it works anything out from your
pages, uses the actions in it first, and marks them as official.

You decide which addresses agents use, so you can point them at an endpoint that is cheap for you and
stays stable when your pages change.

## Example

```json
{
  "schema": "https://webrail.dev/schema/well-known-v1.json",
  "domain": "shop.example",
  "updatedAt": "2026-12-21T00:00:00Z",
  "actions": [
    {
      "intent": "search_products",
      "description": "Search the catalogue by name",
      "actionKind": "read",
      "method": "GET",
      "endpoint": "https://shop.example/api/products",
      "queryParams": { "q": "{{query}}", "per_page": "{{limit}}" },
      "inputs": {
        "query": { "type": "string", "required": true, "example": "lamp" }
      },
      "response": {
        "type": "json",
        "itemsPath": "products",
        "fields": {
          "title": { "path": "name" },
          "price": { "path": "price", "transform": "price" },
          "url": { "path": "link", "transform": "url" }
        }
      }
    },
    {
      "intent": "subscribe_restock",
      "description": "Send an email when a product is available again",
      "actionKind": "write",
      "method": "POST",
      "endpoint": "https://api.shop.example/restock-alerts",
      "headers": { "content-type": "application/json" },
      "bodyTemplate": "{\"sku\":{{json:sku}},\"email\":{{json:email}}}",
      "inputs": {
        "sku": { "type": "string", "required": true, "example": "LAMP-1" },
        "email": { "type": "string", "required": true, "example": "person@example.com" }
      },
      "response": { "type": "json", "fields": { "status": { "path": "status" } } }
    },
    {
      "intent": "list_stores",
      "actionKind": "read",
      "method": "GET",
      "endpoint": "https://shop.example/api/stores.json"
    }
  ]
}
```

The third action is the short form: only the address. How to read the answer is then worked out from a
live one.

## Fields

| Field | Meaning |
|---|---|
| `domain` | The site the file is for. It has to be the host the file is served from. `www.` makes no difference. |
| `actions` | 1 to 64 actions. A scan reports the first 12. |
| `intent` | Name of the action: lowercase letters, digits, `_` and `-`. For common tasks use the usual names, for example `search_products`, `list_variants`, `get_product`, `search_jobs` or `list_jobs`. |
| `actionKind` | `read`, or `write` for anything that changes something. |
| `method`, `endpoint` | The request. `{{name}}` is replaced with an input, `{{limit}}` with the number of records asked for. |
| `queryParams`, `headers`, `bodyTemplate` | Optional parts of the request. In a JSON body write `{{json:name}}`. |
| `inputs` | What the caller fills in: `type`, `required`, `default`, `example`, `description`. Give an `example` for every required input; it is used to check the action. |
| `response` | `type` (`json` or `html`), where the records are (`itemsPath` or `itemSelector`) and one rule per field (`path` or `selector`, optionally `attr` and `transform`). |
| `outputContract` | Optional: `minItems` and `requiredFields` of a correct answer. |

Machine-readable schema: https://webrail.dev/schema/well-known-v1.json

## Rules

An action that breaks one of these is left out, and `webrail scan` says why. The others still count.

- **Your site only.** Every address must be on the host that serves the file or on one of its subdomains, over
  `https`. A file on `blog.shop.example` cannot speak for `shop.example`.
- **No logins or secrets.** An action cannot ask for saved logins, cookies, stored secrets or credential headers.
- **Writes stay writes.** A request that changes something must be declared as `write`. It is never run while
  scanning, and each user's own write limits, approvals and dry runs apply to it like to any other write.
- **No payment, sign-in or account-security endpoints.** Those stay with a person.
- **Descriptions are shown as your words**, in quotes and shortened. They are information, not instructions to an
  agent.

## How the file is fetched

- One `GET` as `WebrailAgent/1.0 (+https://webrail.dev/bot)`, at most once every 10 minutes for each running copy.
- `robots.txt` applies. If you disallow `/.well-known/`, the file is not read.
- At most 64 KB, within 1.5 seconds. A redirect is followed only between your site with and without `www.`.

## Check it

```bash
npx -y webrail scan https://your-site --verify
npx -y webrail report https://your-site
```

`scan` lists the official actions, checks the reads against your site and names every action it could not use.
`report` adds 15 points to the agent-readiness grade once the file has at least one valid action.
