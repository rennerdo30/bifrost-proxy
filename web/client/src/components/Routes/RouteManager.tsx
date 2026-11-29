import { useId, useState, useRef } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { api } from '../../api/client'
import type { Route, RouteTestResult } from '../../api/types'
import { useToast } from '../Toast'
import { ConfirmModal } from '../ConfirmModal'
import { QueryError } from '../QueryError'
import { useModalA11y } from '../../hooks/useModalA11y'

interface RouteFormData {
  name: string
  patterns: string[]
  action: 'server' | 'direct'
  priority: number
}

interface RouteFormModalProps {
  onClose: () => void
  onSubmit: (route: RouteFormData) => void
  route?: Route
  existingNames: string[]
  isPending: boolean
}

function RouteFormModal({ route, onClose, onSubmit, existingNames, isPending }: RouteFormModalProps) {
  const [name, setName] = useState(route?.name ?? '')
  const [patterns, setPatterns] = useState(route?.patterns.join('\n') ?? '')
  const [action, setAction] = useState(route?.action ?? 'server')
  const [priority, setPriority] = useState(route?.priority ?? 100)
  const [error, setError] = useState('')
  const id = useId()
  const requestClose = () => {
    if (!isPending) onClose()
  }
  const panel = useModalA11y(true, requestClose)

  const submit = (event: React.FormEvent) => {
    event.preventDefault()
    if (isPending) return
    const cleanName = name.trim()
    const domains = patterns.split('\n').map(pattern => pattern.trim()).filter(Boolean)
    if (!cleanName) {
      setError('Enter a route name.')
    } else if (cleanName !== route?.name && existingNames.includes(cleanName)) {
      setError('A route with this name already exists.')
    } else if (!domains.length) {
      setError('Enter at least one domain pattern.')
    } else {
      setError('')
      onSubmit({ name: cleanName, patterns: domains, action, priority })
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <div className="absolute inset-0 bg-bifrost-overlay backdrop-blur-sm" onClick={requestClose} aria-hidden="true" />
      <div
        ref={panel}
        role="dialog"
        aria-modal="true"
        aria-labelledby={`${id}-title`}
        className="relative max-h-full w-full max-w-lg overflow-y-auto rounded-xl border border-bifrost-border bg-bifrost-card shadow-2xl"
      >
        <h2 id={`${id}-title`} className="border-b border-bifrost-border px-4 py-4 text-xl font-semibold text-bifrost-text sm:px-6">
          {route ? 'Edit route' : 'Add route'}
        </h2>
        <form onSubmit={submit} className="space-y-4 px-4 py-4 sm:px-6" aria-busy={isPending}>
          {error && <p role="alert" className="rounded-lg bg-bifrost-error/10 p-3 text-sm text-bifrost-error">{error}</p>}
          <fieldset disabled={isPending} className="space-y-4">
            <div>
              <label htmlFor={`${id}-name`} className="mb-1 block text-sm font-medium">Name</label>
              <input id={`${id}-name`} value={name} onChange={e => setName(e.target.value)} className="input w-full" />
            </div>
            <div>
              <label htmlFor={`${id}-patterns`} className="mb-1 block text-sm font-medium">Domain patterns</label>
              <textarea
                id={`${id}-patterns`}
                value={patterns}
                onChange={e => setPatterns(e.target.value)}
                aria-describedby={`${id}-patterns-help`}
                rows={4}
                className="input w-full font-mono text-sm"
              />
              <p id={`${id}-patterns-help`} className="mt-1 text-xs text-bifrost-muted">
                Enter one pattern per line. For example, *.example.com matches subdomains of example.com.
              </p>
            </div>
            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor={`${id}-action`} className="mb-1 block text-sm font-medium">Action</label>
                <select id={`${id}-action`} value={action} onChange={e => setAction(e.target.value as RouteFormData['action'])} className="input w-full">
                  <option value="server">Server (Proxy)</option>
                  <option value="direct">Direct</option>
                </select>
              </div>
              <div>
                <label htmlFor={`${id}-priority`} className="mb-1 block text-sm font-medium">Priority</label>
                <input
                  id={`${id}-priority`}
                  type="number"
                  value={priority}
                  min={0}
                  max={1000}
                  onChange={e => setPriority(Number(e.target.value))}
                  className="input w-full"
                />
                <p className="mt-1 text-xs text-bifrost-muted">Higher priorities are checked first.</p>
              </div>
            </div>
            <div className="flex justify-end gap-3 border-t border-bifrost-border pt-4">
              <button type="button" onClick={requestClose} className="btn btn-secondary">Cancel</button>
              <button type="submit" className="btn btn-primary">{isPending ? 'Saving…' : route ? 'Save changes' : 'Add route'}</button>
            </div>
          </fieldset>
        </form>
      </div>
    </div>
  )
}

export function RouteManager({ readOnly = false }: { readOnly?: boolean }) {
  const queryClient = useQueryClient()
  const { showToast } = useToast()
  const fileInputRef = useRef<HTMLInputElement>(null)

  const [showAddModal, setShowAddModal] = useState(false)
  const [showEditModal, setShowEditModal] = useState(false)
  const [showDeleteConfirm, setShowDeleteConfirm] = useState(false)
  const [selectedRoute, setSelectedRoute] = useState<Route | null>(null)
  const [testDomain, setTestDomain] = useState('')
  const [testResult, setTestResult] = useState<RouteTestResult | null>(null)

  const { data: routes = [], isLoading, isError, error, refetch } = useQuery({
    queryKey: ['routes'],
    queryFn: api.getRoutes,
  })

  const addMutation = useMutation({
    mutationFn: (route: RouteFormData) => api.addRoute({
      name: route.name,
      domains: route.patterns,
      action: route.action,
      priority: route.priority,
    }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['routes'] })
      queryClient.invalidateQueries({ queryKey: ['config'] })
      setShowAddModal(false)
      showToast('Route added successfully', 'success')
    },
    onError: (err: Error) => {
      showToast(`Failed to add route: ${err.message}`, 'error')
    },
  })

  const removeMutation = useMutation({
    mutationFn: (name: string) => api.removeRoute(name),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['routes'] })
      queryClient.invalidateQueries({ queryKey: ['config'] })
      setShowDeleteConfirm(false)
      setSelectedRoute(null)
      showToast('Route removed successfully', 'success')
    },
    onError: (err: Error) => {
      showToast(`Failed to remove route: ${err.message}`, 'error')
    },
  })

  const editMutation = useMutation({
    mutationFn: ({ name, route }: { name: string; route: RouteFormData }) => api.updateRoute(name, {
      name: route.name,
      domains: route.patterns,
      action: route.action,
      priority: route.priority,
    }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['routes'] })
      queryClient.invalidateQueries({ queryKey: ['config'] })
      setShowEditModal(false)
      setSelectedRoute(null)
      showToast('Route updated successfully', 'success')
    },
    onError: (err: Error) => {
      showToast(`Failed to update route: ${err.message}`, 'error')
    },
  })

  const testMutation = useMutation({
    mutationFn: api.testRoute,
    onSuccess: (data) => setTestResult(data),
    onError: (err: Error) => {
      showToast(`Failed to test route: ${err.message}`, 'error')
    },
  })

  const handleTest = (e: React.FormEvent) => {
    e.preventDefault()
    if (testDomain.trim()) {
      testMutation.mutate(testDomain.trim())
    }
  }

  const handleExport = async (format: 'json' | 'yaml') => {
    try {
      const blob = await api.exportRoutes(format)
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `bifrost-routes.${format}`
      a.click()
      URL.revokeObjectURL(url)
      showToast('Routes exported successfully', 'success')
    } catch (err) {
      showToast(`Failed to export routes: ${err instanceof Error ? err.message : 'Unknown error'}`, 'error')
    }
  }

  const handleImport = () => {
    fileInputRef.current?.click()
  }

  const handleFileSelect = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return

    try {
      const content = await file.text()
      let importedRoutes: Route[]

      if (file.name.endsWith('.json')) {
        importedRoutes = JSON.parse(content)
      } else if (file.name.endsWith('.yaml') || file.name.endsWith('.yml')) {
        // Simple YAML parsing for routes
        const lines = content.split('\n')
        importedRoutes = []
        let currentRoute: Partial<Route> | null = null

        for (const line of lines) {
          const trimmed = line.trim()
          if (trimmed.startsWith('- name:')) {
            if (currentRoute && currentRoute.name) {
              importedRoutes.push(currentRoute as Route)
            }
            currentRoute = {
              name: trimmed.replace('- name:', '').trim().replace(/"/g, ''),
              patterns: [],
              action: 'server',
              priority: 100,
            }
          } else if (currentRoute) {
            if (trimmed.startsWith('- "') || trimmed.startsWith("- '")) {
              currentRoute.patterns = currentRoute.patterns || []
              currentRoute.patterns.push(trimmed.slice(3, -1))
            } else if (trimmed.startsWith('action:')) {
              currentRoute.action = trimmed.replace('action:', '').trim().replace(/"/g, '') as 'server' | 'direct'
            } else if (trimmed.startsWith('priority:')) {
              currentRoute.priority = parseInt(trimmed.replace('priority:', '').trim()) || 100
            }
          }
        }
        if (currentRoute && currentRoute.name) {
          importedRoutes.push(currentRoute as Route)
        }
      } else {
        showToast('Unsupported file format. Use JSON or YAML.', 'error')
        return
      }

      if (!Array.isArray(importedRoutes) || importedRoutes.length === 0) {
        showToast('No valid routes found in file', 'error')
        return
      }

      const results = await api.importRoutes(importedRoutes)
      const successCount = results.filter(r => r.success).length
      const failCount = results.filter(r => !r.success).length

      queryClient.invalidateQueries({ queryKey: ['routes'] })
      queryClient.invalidateQueries({ queryKey: ['config'] })

      if (failCount === 0) {
        showToast(`Successfully imported ${successCount} route(s)`, 'success')
      } else {
        showToast(`Imported ${successCount} route(s), ${failCount} failed`, 'warning')
      }
    } catch (err) {
      showToast(`Failed to import routes: ${err instanceof Error ? err.message : 'Unknown error'}`, 'error')
    }

    // Reset file input
    if (fileInputRef.current) {
      fileInputRef.current.value = ''
    }
  }

  const existingNames = routes.map(r => r.name)

  if (isLoading) {
    return (
      <div className="flex items-center justify-center py-8">
        <div className="animate-spin w-6 h-6 border-2 border-bifrost-accent border-t-transparent rounded-full" />
      </div>
    )
  }

  if (isError) {
    return <QueryError what="routes" error={error} onRetry={() => refetch()} />
  }

  return (
    <div className="space-y-4">
      {/* Route Tester */}
      <div className="p-4 bg-bifrost-bg/50 rounded-lg border border-bifrost-border">
        <h4 className="text-sm font-medium text-bifrost-text mb-3">Test Domain Routing</h4>
        <form onSubmit={handleTest} className="flex gap-2">
          <input
            type="text"
            placeholder="Enter domain (e.g., google.com)"
            value={testDomain}
            onChange={(e) => setTestDomain(e.target.value)}
            aria-label="Domain to test"
            className="input min-w-0 flex-1"
          />
          <button
            type="submit"
            disabled={!testDomain.trim() || testMutation.isPending}
            className="btn btn-primary"
          >
            {testMutation.isPending ? 'Testing...' : 'Test'}
          </button>
        </form>
        {testResult && (
          <div className="mt-3 p-3 bg-bifrost-card rounded border border-bifrost-border">
            <div className="flex items-center justify-between">
              <span className="font-mono text-sm text-bifrost-text">{testResult.domain}</span>
              <span className={`badge ${testResult.action === 'server' ? 'badge-server' : 'badge-direct'}`}>
                {testResult.action}
              </span>
            </div>
            {testResult.matched_route && (
              <p className="text-xs text-bifrost-muted mt-1">Matched: {testResult.matched_route}</p>
            )}
          </div>
        )}
      </div>

      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-sm text-bifrost-muted">
          {routes.length} route{routes.length !== 1 ? 's' : ''} configured
        </div>
        <div className="flex flex-wrap gap-2">
          <button onClick={handleImport} disabled={readOnly} className="btn btn-secondary text-sm">
            <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-8l-4-4m0 0L8 8m4-4v12" />
            </svg>
            Import
          </button>
          <button onClick={() => handleExport('json')} className="btn btn-secondary text-sm">
            <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4" />
            </svg>
            Export
          </button>
          <button onClick={() => setShowAddModal(true)} disabled={readOnly} className="btn btn-primary text-sm">
            <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 4v16m8-8H4" />
            </svg>
            Add Route
          </button>
        </div>
      </div>

      {/* Hidden file input for import */}
      <input
        ref={fileInputRef}
        type="file"
        accept=".json,.yaml,.yml"
        onChange={handleFileSelect}
        className="hidden"
      />

      {/* Routes Table */}
      {routes.length === 0 ? (
        <div className="text-center py-8 text-bifrost-muted">
          <svg className="w-12 h-12 mx-auto mb-3 opacity-50" fill="none" viewBox="0 0 24 24" stroke="currentColor">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M9 20l-5.447-2.724A1 1 0 013 16.382V5.618a1 1 0 011.447-.894L9 7m0 13l6-3m-6 3V7m6 10l4.553 2.276A1 1 0 0021 18.382V7.618a1 1 0 00-.553-.894L15 4m0 13V4m0 0L9 7" />
          </svg>
          <p>No routes configured</p>
          <p className="text-sm mt-1">Add a route to control how traffic is routed.</p>
        </div>
      ) : (
        <div className="overflow-x-auto rounded-lg border border-bifrost-border">
          <table className="w-full text-sm">
            <thead className="bg-bifrost-bg/50 border-b border-bifrost-border">
              <tr>
                <th className="px-4 py-3 text-left font-medium text-bifrost-muted">Priority</th>
                <th className="px-4 py-3 text-left font-medium text-bifrost-muted">Name</th>
                <th className="px-4 py-3 text-left font-medium text-bifrost-muted">Patterns</th>
                <th className="px-4 py-3 text-left font-medium text-bifrost-muted">Action</th>
                <th className="px-4 py-3 text-right font-medium text-bifrost-muted">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-bifrost-border">
              {routes
                .sort((a, b) => b.priority - a.priority)
                .map((route) => (
                  <tr key={route.name} className="hover:bg-bifrost-card-hover transition-colors">
                    <td className="px-4 py-3">
                      <span className="inline-flex items-center justify-center w-8 h-6 text-xs font-medium bg-bifrost-bg rounded">
                        {route.priority}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-medium text-bifrost-text">{route.name}</td>
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap gap-1">
                        {route.patterns.slice(0, 3).map((pattern, idx) => (
                          <code key={idx} className="px-2 py-0.5 text-xs bg-bifrost-bg rounded font-mono text-bifrost-muted">
                            {pattern}
                          </code>
                        ))}
                        {route.patterns.length > 3 && (
                          <span className="text-xs text-bifrost-muted">+{route.patterns.length - 3} more</span>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <span className={`badge ${route.action === 'server' ? 'badge-server' : 'badge-direct'}`}>
                        {route.action}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-right">
                      <div className="flex justify-end gap-1">
                        <button
                          onClick={() => {
                            setSelectedRoute(route)
                            setShowEditModal(true)
                          }}
                          className="p-1.5 text-bifrost-muted hover:text-bifrost-accent transition-colors"
                          aria-label={`Edit route ${route.name}`}
                          disabled={readOnly}
                        >
                          <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M11 5H6a2 2 0 00-2 2v11a2 2 0 002 2h11a2 2 0 002-2v-5m-1.414-9.414a2 2 0 112.828 2.828L11.828 15H9v-2.828l8.586-8.586z" />
                          </svg>
                        </button>
                        <button
                          onClick={() => {
                            setSelectedRoute(route)
                            setShowDeleteConfirm(true)
                          }}
                          className="p-1.5 text-bifrost-muted hover:text-bifrost-error transition-colors"
                          aria-label={`Delete route ${route.name}`}
                          disabled={readOnly}
                        >
                          <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16" />
                          </svg>
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
            </tbody>
          </table>
        </div>
      )}

      {showAddModal && (
        <RouteFormModal
          onClose={() => setShowAddModal(false)}
          onSubmit={route => addMutation.mutate(route)}
          existingNames={existingNames}
          isPending={addMutation.isPending}
        />
      )}

      {showEditModal && selectedRoute && (
        <RouteFormModal
          route={selectedRoute}
          onClose={() => {
            setShowEditModal(false)
            setSelectedRoute(null)
          }}
          onSubmit={route => editMutation.mutate({ name: selectedRoute.name, route })}
          existingNames={existingNames}
          isPending={editMutation.isPending}
        />
      )}

      <ConfirmModal
        isOpen={showDeleteConfirm}
        onClose={() => {
          setShowDeleteConfirm(false)
          setSelectedRoute(null)
        }}
        onConfirm={() => { if (selectedRoute) return removeMutation.mutateAsync(selectedRoute.name) }}
        title="Delete Route"
        message={`Are you sure you want to delete the route "${selectedRoute?.name}"? This action cannot be undone.`}
        confirmLabel="Delete"
        variant="danger"
      />
    </div>
  )
}
