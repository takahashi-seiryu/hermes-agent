import assert from 'node:assert/strict'

import { test } from 'vitest'

import { buildAgentRoster } from './connection-registry'
import { buildRegistryProfileRoutes } from './plugin-profile-routes'
import { managedSshConfig } from './ssh-shared-profile-backend'

const source = {
  id: 'test-ssh',
  kind: 'ssh' as const,
  label: 'Test',
  host: 'example.invalid',
  remoteProfile: 'default'
}

test('a root SSH connection lists and routes each named remote agent to its own profile', () => {
  const profiles = ['default', 'triage']
  const agents = buildAgentRoster([{ connection: source, profiles }])
  const routes = buildRegistryProfileRoutes({ agents, sources: [source] })

  assert.deepEqual(
    agents.map(agent => agent.targetProfile),
    profiles
  )
  assert.deepEqual(
    routes.map(route => route.targetProfile),
    profiles
  )
})

test('a root SSH connection dials the named scope instead of default', () => {
  assert.equal(managedSshConfig(source, 'triage')?.remoteProfile, 'triage')
  assert.equal(managedSshConfig(source, 'default')?.remoteProfile, 'default')
})

test('an explicitly pinned non-default profile remains pinned', () => {
  const alias = { ...source, remoteProfile: 'writer' }
  assert.equal(managedSshConfig(alias, 'default')?.remoteProfile, 'writer')
  assert.equal(managedSshConfig(alias, 'triage')?.remoteProfile, 'writer')
})
