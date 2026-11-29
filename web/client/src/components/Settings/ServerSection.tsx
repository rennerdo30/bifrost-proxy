import { useQuery } from '@tanstack/react-query'
import { api } from '../../api/client'
import { useStatus } from '../../hooks/useStatus'
import {
  FormInput,
  FormNumber,
  FormSelect,
  FormPassword,
  FormDuration,
  ConfigSection,
} from '../form'
import { ServerIcon } from '../icons'
import { useSettings } from './SettingsContext'

export function ServerSection({ disabled = false }: { disabled?: boolean }) {
  const { getValue, getNestedValue, updateField, updateNestedField } = useSettings()
  const { data: network, isPending, isError } = useQuery({
    queryKey: ['network-interfaces'],
    queryFn: api.getNetworkInterfaces,
    retry: false,
    refetchOnWindowFocus: true,
  })
  const { data: status } = useStatus()
  const address = getValue('server', 'address', '') as string
  const interfaceName = getValue('server', 'interface', '') as string
  const interfaces = network?.interfaces ?? []
  const interfaceOptions = [
    { value: '', label: 'Automatic (system routing)' },
    ...interfaces.map(({ name, up, loopback }) => ({
      value: name,
      label: up ? (loopback ? `${name} (loopback)` : name) : `${name} (down)`,
    })),
  ]
  if (interfaceName && !interfaces.some(iface => iface.name === interfaceName)) {
    interfaceOptions.push({ value: interfaceName, label: `${interfaceName} (unavailable)` })
  }
  const interfaceError = status?.server_interface === interfaceName && status?.server_address === address
    ? status.server_error
    : undefined

  let interfaceHelp = 'Choose the interface for connections from this client to the Bifrost server.'
  if (isPending) interfaceHelp = 'Loading network interfaces…'
  else if (isError) interfaceHelp = 'Could not load network interfaces.'
  else if (!network?.supported) interfaceHelp = 'This client platform does not support selecting a network interface.'

  return (
    <ConfigSection
      disabled={disabled}
      title="Bifrost Server"
      icon={<ServerIcon />}
      description="Connect to your Bifrost server to route traffic securely"
    >
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <FormInput
          label="Server Address"
          description="Your Bifrost server address and port"
          placeholder="bifrost.example.com:8080"
          value={address}
          onChange={(v) => updateField('server', 'address', v)}
        />
        <FormSelect
          label="Network Interface"
          description={interfaceHelp}
          value={interfaceName}
          onChange={(value) => updateField('server', 'interface', value)}
          options={interfaceOptions}
          error={interfaceError}
          disabled={disabled || (!network?.supported && !interfaceName)}
          className="w-full"
        />
        <FormSelect
          label="Connection Protocol"
          value={getValue('server', 'protocol', 'http') as string}
          onChange={(v) => updateField('server', 'protocol', v)}
          options={[
            { value: 'http', label: 'HTTP' },
            { value: 'socks5', label: 'SOCKS5' },
          ]}
        />
        <FormInput
          label="Username"
          placeholder="Optional"
          value={getValue('server', 'username', '') as string}
          onChange={(v) => updateField('server', 'username', v)}
        />
        <FormPassword
          label="Password"
          placeholder="Optional"
          value={getValue('server', 'password', '') as string}
          onChange={(v) => updateField('server', 'password', v)}
        />
        <FormDuration
          label="Timeout"
          description="Connection timeout"
          value={getValue('server', 'timeout', '30s') as string}
          onChange={(v) => updateField('server', 'timeout', v)}
        />
        <FormNumber
          label="Retry Count"
          value={getValue('server', 'retry_count', 3) as number}
          onChange={(v) => updateField('server', 'retry_count', v)}
          min={0}
          max={10}
        />
        <FormDuration
          label="Retry Delay"
          value={getValue('server', 'retry_delay', '1s') as string}
          onChange={(v) => updateField('server', 'retry_delay', v)}
        />
      </div>

      <div className="mt-4 border-t border-bifrost-border pt-4">
        <div className="mb-3 flex flex-wrap items-center gap-2">
          <h4 className="text-sm font-medium text-bifrost-text">Health Check</h4>
          <span className="rounded bg-bifrost-warning/20 px-2 py-0.5 text-[10px] font-semibold uppercase text-bifrost-warning">
            Restart Required
          </span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <FormSelect
            label="Type"
            value={getNestedValue('server', ['health_check', 'type'], 'tcp') as string}
            onChange={(v) => updateNestedField('server', ['health_check', 'type'], v)}
            options={[
              { value: 'tcp', label: 'TCP' },
              { value: 'http', label: 'HTTP' },
              { value: 'ping', label: 'Ping' },
            ]}
          />
          <FormDuration
            label="Interval"
            value={getNestedValue('server', ['health_check', 'interval'], '30s') as string}
            onChange={(v) => updateNestedField('server', ['health_check', 'interval'], v)}
          />
          <FormDuration
            label="Timeout"
            value={getNestedValue('server', ['health_check', 'timeout'], '5s') as string}
            onChange={(v) => updateNestedField('server', ['health_check', 'timeout'], v)}
          />
          <FormInput
            label="Target"
            placeholder="e.g., google.com:80"
            value={getNestedValue('server', ['health_check', 'target'], '') as string}
            onChange={(v) => updateNestedField('server', ['health_check', 'target'], v)}
          />
        </div>
      </div>
    </ConfigSection>
  )
}
