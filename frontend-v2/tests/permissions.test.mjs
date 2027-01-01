import test from "node:test";
import assert from "node:assert/strict";

import {
  PERMISSIONS,
  getRolePermissions,
  hasPermission,
  getCapabilities,
} from "../src/permissions.js";

const expectedRead = [
  "dashboard:read",
  "alerts:read",
  "incidents:read",
  "ml:read",
];

const expectedWrite = [
  "alerts:acknowledge",
  "alerts:resolve",
  "incidents:update",
  "logs:upload",
  "logs:analyze",
  "ml:analyze",
];

const expectedAdmin = [
  "users:manage",
  "audit:read",
];

const expectedPolicy = {
  ADMIN: [
    ...expectedRead,
    ...expectedWrite,
    ...expectedAdmin,
  ],

  ANALYST: [
    ...expectedRead,
    ...expectedWrite,
  ],

  VIEWER: [
    ...expectedRead,
  ],
};

test("Permission inventory contains exactly twelve permissions", () => {
  assert.deepEqual(
    [...Object.values(PERMISSIONS)].sort(),
    [
      ...expectedRead,
      ...expectedWrite,
      ...expectedAdmin,
    ].sort(),
  );
});

for (const [role, expected] of Object.entries(expectedPolicy)) {
  test(`${role} has the exact permission set`, () => {
    assert.deepEqual(
      [...getRolePermissions(role)].sort(),
      [...expected].sort(),
    );
  });

  for (const permission of Object.values(PERMISSIONS)) {
    test(`${role}: ${permission}`, () => {
      assert.equal(
        hasPermission(role, permission),
        expected.includes(permission),
      );
    });
  }
}

const invalidRoles = [
  null,
  undefined,
  "",
  "admin",
  "viewer",
  "ROOT",
  "SUPERADMIN",
  "ADMIN ",
  " ADMIN",
  "VIEWER\n",
  "__proto__",
  "constructor",
  "toString",
  1,
  [],
  {},
];

invalidRoles.forEach((role, index) => {
  test(`Invalid role ${index + 1} is denied`, () => {
    assert.deepEqual(
      getRolePermissions(role),
      [],
    );

    for (const permission of Object.values(PERMISSIONS)) {
      assert.equal(
        hasPermission(role, permission),
        false,
      );
    }

    assert.equal(
      Object.values(getCapabilities(role)).every(
        (value) => value === false,
      ),
      true,
    );
  });
});

const invalidPermissions = [
  null,
  undefined,
  "",
  "unknown:permission",
  "ALERTS_READ",
  "alerts:read ",
  "__proto__",
  1,
  [],
  {},
];

invalidPermissions.forEach((permission, index) => {
  test(`Invalid permission ${index + 1} is denied`, () => {
    assert.equal(
      hasPermission("ADMIN", permission),
      false,
    );
  });
});

test("Administrator has every interface capability", () => {
  const capabilities = getCapabilities("ADMIN");

  assert.equal(
    Object.keys(capabilities).length,
    12,
  );

  assert.equal(
    Object.values(capabilities).every(
      (value) => value === true,
    ),
    true,
  );
});

test("Analyst has operational but not administrative capabilities", () => {
  assert.deepEqual(
    getCapabilities("ANALYST"),
    {
      canViewDashboard: true,
      canViewAlerts: true,
      canAcknowledgeAlerts: true,
      canResolveAlerts: true,
      canViewIncidents: true,
      canUpdateIncidents: true,
      canUploadLogs: true,
      canAnalyzeLogs: true,
      canViewML: true,
      canAnalyzeML: true,
      canManageUsers: false,
      canViewAudit: false,
    },
  );
});

test("Viewer receives read-only interface capabilities", () => {
  assert.deepEqual(
    getCapabilities("VIEWER"),
    {
      canViewDashboard: true,
      canViewAlerts: true,
      canAcknowledgeAlerts: false,
      canResolveAlerts: false,
      canViewIncidents: true,
      canUpdateIncidents: false,
      canUploadLogs: false,
      canAnalyzeLogs: false,
      canViewML: true,
      canAnalyzeML: false,
      canManageUsers: false,
      canViewAudit: false,
    },
  );
});

test("Permission constants are immutable", () => {
  assert.equal(
    Object.isFrozen(PERMISSIONS),
    true,
  );

  assert.throws(() => {
    PERMISSIONS.ALERTS_READ = "invalid";
  }, TypeError);
});

for (const role of Object.keys(expectedPolicy)) {
  test(`${role} permission collection is immutable`, () => {
    const permissions = getRolePermissions(role);

    assert.equal(
      Object.isFrozen(permissions),
      true,
    );

    assert.throws(() => {
      permissions.push("invalid");
    }, TypeError);
  });
}

test("Capability objects are immutable", () => {
  const capabilities = getCapabilities("VIEWER");

  assert.equal(
    Object.isFrozen(capabilities),
    true,
  );

  assert.throws(() => {
    capabilities.canResolveAlerts = true;
  }, TypeError);
});

test("Unknown role permission collection is immutable", () => {
  assert.equal(
    Object.isFrozen(getRolePermissions("UNKNOWN")),
    true,
  );
});
