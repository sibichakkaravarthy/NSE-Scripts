-- Filename: subdomain-resolve.nse
--
-- Usage:
--   nmap --script ./subdomain-resolve.nse --script-args "domain=example.com" <target>
--
-- Description:
--   This script tries a small wordlist of common subdomains for a domain
--   and resolves them to IP addresses.

description = [[
Enumerates subdomains of a given domain and resolves them to IPs.
Useful for reconnaissance and attack surface discovery.
]]

---
-- @args domain The target domain to brute-force subdomains for.
-- @args wordlist Optional custom wordlist file. Default: built-in small list.
--
-- @usage
-- nmap --script ./subdomain-resolve.nse --script-args "domain=example.com" 127.0.0.1
--
-- @output
-- | subdomain-resolve:
-- |   www.example.com -> 93.184.216.34
-- |   mail.example.com -> 93.184.216.25
-- |_  api.example.com -> 93.184.216.50

author = "Sibi"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

local nmap = require "nmap"
local dns = require "dns"
local stdnse = require "stdnse"

-- Built-in subdomain list (you can extend this)
local default_subs = {
  "www", "mail", "ftp", "api", "dev", "test", "portal", "vpn", "db"
}

-- Rule: run only if "domain" arg is provided
hostrule = function(host)
  local domain = stdnse.get_script_args("domain")
  return domain ~= nil
end

-- Main action
action = function(host)
  local results = {}
  local domain = stdnse.get_script_args("domain")
  if not domain then
    return "Error: please provide --script-args domain=<domain>"
  end

  -- Resolve each subdomain
  for _, sub in ipairs(default_subs) do
    local fqdn = sub .. "." .. domain
    local status, result = dns.query(fqdn, { dtype = "A" })
    if status and result and result[1] and result[1].address then
      table.insert(results, fqdn .. " -> " .. result[1].address)
    end
  end

  if #results > 0 then
    return stdnse.format_output(true, results)
  else
    return "No subdomains resolved"
  end
end
