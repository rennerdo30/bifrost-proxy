import type { DomainBlocklistConfig } from '../../../api/types'
import { ArrayInput } from '../ArrayInput'
import { Section } from '../Section'

interface DomainBlocklistSectionProps {
  config?: DomainBlocklistConfig
  onChange: (config: DomainBlocklistConfig) => void
}

export function DomainBlocklistSection({ config, onChange }: DomainBlocklistSectionProps) {
  const enabled = config?.enabled ?? false

  return (
    <Section
      sectionKey="domain_blocklist"
      title="Domain Blocklist"
      description="Block listed destinations on this server’s HTTP and SOCKS5 proxies"
    >
      <div className="space-y-4">
        <label className="flex items-center gap-3">
          <input
            type="checkbox"
            checked={enabled}
            onChange={(event) => onChange({ ...config, enabled: event.target.checked })}
            className="h-4 w-4 accent-bifrost-accent"
          />
          <span className="text-sm font-medium text-bifrost-text">Enable the built-in blocklist</span>
        </label>
        <p className="text-sm text-bifrost-muted">
          Bifrost downloads the lite list in the background. Check the server log for the last refresh.
          {' '}
          <a
            href="https://github.com/rennerdo30/dns-blocklist"
            target="_blank"
            rel="noopener noreferrer"
            className="text-bifrost-accent hover:underline"
          >
            View list source
          </a>
        </p>
        {enabled && (
          <ArrayInput
            label="Allowed domains (exact names)"
            values={config?.allowlist ?? []}
            onChange={(allowlist) => onChange({ enabled, allowlist })}
            placeholder="e.g. example.com"
          />
        )}
      </div>
    </Section>
  )
}
