import test from 'node:test';
import assert from 'node:assert/strict';
import {authorizeHierarchy} from './hierarchy-auth.mjs';
const base = {
  "organizations": [
    {
      "org": "o",
      "enabled": true
    },
    {
      "org": "other",
      "enabled": true
    }
  ],
  "brands": [
    {
      "org": "o",
      "brand": "a",
      "enabled": true
    },
    {
      "org": "o",
      "brand": "b",
      "enabled": true
    },
    {
      "org": "other",
      "brand": "a",
      "enabled": true
    }
  ],
  "clients": [
    {
      "org": "o",
      "brand": "a",
      "client": "one",
      "enabled": true
    },
    {
      "org": "o",
      "brand": "a",
      "client": "two",
      "enabled": true
    },
    {
      "org": "o",
      "brand": "b",
      "client": "one",
      "enabled": true
    },
    {
      "org": "other",
      "brand": "a",
      "client": "one",
      "enabled": true
    }
  ],
  "hosts": [
    {
      "origin": "https://admin.example.test",
      "issuer": "https://identity.example.test",
      "audience": "admin",
      "org": "o",
      "brand": null,
      "enabled": true
    },
    {
      "origin": "https://a.example.test",
      "issuer": "https://identity.example.test",
      "audience": "a",
      "org": "o",
      "brand": "a",
      "enabled": true
    },
    {
      "origin": "https://b.example.test",
      "issuer": "https://identity.example.test",
      "audience": "b",
      "org": "o",
      "brand": "b",
      "enabled": true
    },
    {
      "origin": "https://other.example.test",
      "issuer": "https://identity.example.test",
      "audience": "other",
      "org": "other",
      "brand": "a",
      "enabled": true
    }
  ],
  "grants": [
    {
      "issuer": "https://identity.example.test",
      "subject": "parent",
      "role": "org_admin",
      "org": "o",
      "brand": null,
      "client": null,
      "enabled": true
    },
    {
      "issuer": "https://identity.example.test",
      "subject": "brandadmin",
      "role": "brand_admin",
      "org": "o",
      "brand": "a",
      "client": null,
      "enabled": true
    },
    {
      "issuer": "https://identity.example.test",
      "subject": "operator",
      "role": "operator",
      "org": "o",
      "brand": "a",
      "client": "one",
      "enabled": true
    },
    {
      "issuer": "https://identity.example.test",
      "subject": "customer",
      "role": "customer",
      "org": "o",
      "brand": "a",
      "client": "one",
      "enabled": true
    },
    {
      "issuer": "https://identity.example.test",
      "subject": "customer2",
      "role": "customer",
      "org": "o",
      "brand": "a",
      "client": "two",
      "enabled": true
    },
    {
      "issuer": "https://identity.example.test",
      "subject": "otheradmin",
      "role": "org_admin",
      "org": "other",
      "brand": null,
      "client": null,
      "enabled": true
    }
  ]
};
const cases = [
  {
    "name": "parent lists organization brands",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "parent",
      "audience": "admin",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://admin.example.test",
      "org": "o",
      "brand": null,
      "client": null,
      "action": "list_brands"
    },
    "expected": true,
    "snapshot": null
  },
  {
    "name": "parent views second brand",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "parent",
      "audience": "admin",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://admin.example.test",
      "org": "o",
      "brand": "b",
      "client": "one",
      "action": "view_client"
    },
    "expected": true,
    "snapshot": null
  },
  {
    "name": "parent administers second brand from branded host",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "parent",
      "audience": "b",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://b.example.test",
      "org": "o",
      "brand": "b",
      "client": "one",
      "action": "invite_customer"
    },
    "expected": true,
    "snapshot": null
  },
  {
    "name": "parent cannot connect for customer",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "parent",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": "one",
      "action": "connect_start"
    },
    "expected": false,
    "snapshot": null
  },
  {
    "name": "parent cannot approve as customer",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "parent",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": "one",
      "action": "approve_content"
    },
    "expected": false,
    "snapshot": null
  },
  {
    "name": "parent cannot cross organization",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "parent",
      "audience": "other",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://other.example.test",
      "org": "other",
      "brand": "a",
      "client": "one",
      "action": "view_client"
    },
    "expected": false,
    "snapshot": null
  },
  {
    "name": "brand admin lists brand clients",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "brandadmin",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": null,
      "action": "list_clients"
    },
    "expected": true,
    "snapshot": null
  },
  {
    "name": "brand admin invites second client",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "brandadmin",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": "two",
      "action": "invite_customer"
    },
    "expected": true,
    "snapshot": null
  },
  {
    "name": "brand admin cannot enter parent host",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "brandadmin",
      "audience": "admin",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://admin.example.test",
      "org": "o",
      "brand": "a",
      "client": "one",
      "action": "view_client"
    },
    "expected": false,
    "snapshot": null
  },
  {
    "name": "brand admin cannot access another brand",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "brandadmin",
      "audience": "b",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://b.example.test",
      "org": "o",
      "brand": "b",
      "client": "one",
      "action": "view_client"
    },
    "expected": false,
    "snapshot": null
  },
  {
    "name": "brand admin cannot use own hostname for another brand",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "brandadmin",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "b",
      "client": "one",
      "action": "view_client"
    },
    "expected": false,
    "snapshot": null
  },
  {
    "name": "brand admin cannot list organization brands",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "brandadmin",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": null,
      "client": null,
      "action": "list_brands"
    },
    "expected": false,
    "snapshot": null
  },
  {
    "name": "operator can view assigned client",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "operator",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": "one",
      "action": "view_client"
    },
    "expected": true,
    "snapshot": null
  },
  {
    "name": "operator can revoke assigned invitation",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "operator",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": "one",
      "action": "revoke_invitation"
    },
    "expected": true,
    "snapshot": null
  },
  {
    "name": "operator cannot view sibling client",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "operator",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": "two",
      "action": "view_client"
    },
    "expected": false,
    "snapshot": null
  },
  {
    "name": "operator cannot list all clients",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "operator",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": null,
      "action": "list_clients"
    },
    "expected": false,
    "snapshot": null
  },
  {
    "name": "customer can view own client",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "customer",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": "one",
      "action": "view_client"
    },
    "expected": true,
    "snapshot": null
  },
  {
    "name": "customer can start own consent flow",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "customer",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": "one",
      "action": "connect_start"
    },
    "expected": true,
    "snapshot": null
  },
  {
    "name": "customer can approve own content",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "customer",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": "one",
      "action": "approve_content"
    },
    "expected": true,
    "snapshot": null
  },
  {
    "name": "customer cannot view sibling client",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "customer",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": "two",
      "action": "view_client"
    },
    "expected": false,
    "snapshot": null
  },
  {
    "name": "customer cannot invite other customers",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "customer",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": "one",
      "action": "invite_customer"
    },
    "expected": false,
    "snapshot": null
  },
  {
    "name": "customer cannot cross brand same client ID",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "customer",
      "audience": "b",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://b.example.test",
      "org": "o",
      "brand": "b",
      "client": "one",
      "action": "view_client"
    },
    "expected": false,
    "snapshot": null
  },
  {
    "name": "unassigned verified human denied",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "unknown",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": "one",
      "action": "view_client"
    },
    "expected": false,
    "snapshot": null
  },
  {
    "name": "service identity denied",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "parent",
      "audience": "a",
      "kind": "service",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": "one",
      "action": "view_client"
    },
    "expected": false,
    "snapshot": null
  },
  {
    "name": "unverified identity denied",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "parent",
      "audience": "a",
      "kind": "human",
      "verified": false
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": "one",
      "action": "view_client"
    },
    "expected": false,
    "snapshot": null
  },
  {
    "name": "wrong issuer denied",
    "principal": {
      "issuer": "https://evil.example.test",
      "subject": "parent",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": "one",
      "action": "view_client"
    },
    "expected": false,
    "snapshot": null
  },
  {
    "name": "wrong audience denied",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "parent",
      "audience": "b",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": "one",
      "action": "view_client"
    },
    "expected": false,
    "snapshot": null
  },
  {
    "name": "unrecognized host denied",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "parent",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://evil.example.test",
      "org": "o",
      "brand": "a",
      "client": "one",
      "action": "view_client"
    },
    "expected": false,
    "snapshot": null
  },
  {
    "name": "unknown action denied",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "parent",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": "one",
      "action": "provider_publish"
    },
    "expected": false,
    "snapshot": null
  },
  {
    "name": "unknown client denied",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "parent",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": "missing",
      "action": "view_client"
    },
    "expected": false,
    "snapshot": null
  },
  {
    "name": "revoked grant denied",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "customer",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": "one",
      "action": "view_client"
    },
    "expected": false,
    "snapshot": {
      "organizations": [
        {
          "org": "o",
          "enabled": true
        },
        {
          "org": "other",
          "enabled": true
        }
      ],
      "brands": [
        {
          "org": "o",
          "brand": "a",
          "enabled": true
        },
        {
          "org": "o",
          "brand": "b",
          "enabled": true
        },
        {
          "org": "other",
          "brand": "a",
          "enabled": true
        }
      ],
      "clients": [
        {
          "org": "o",
          "brand": "a",
          "client": "one",
          "enabled": true
        },
        {
          "org": "o",
          "brand": "a",
          "client": "two",
          "enabled": true
        },
        {
          "org": "o",
          "brand": "b",
          "client": "one",
          "enabled": true
        },
        {
          "org": "other",
          "brand": "a",
          "client": "one",
          "enabled": true
        }
      ],
      "hosts": [
        {
          "origin": "https://admin.example.test",
          "issuer": "https://identity.example.test",
          "audience": "admin",
          "org": "o",
          "brand": null,
          "enabled": true
        },
        {
          "origin": "https://a.example.test",
          "issuer": "https://identity.example.test",
          "audience": "a",
          "org": "o",
          "brand": "a",
          "enabled": true
        },
        {
          "origin": "https://b.example.test",
          "issuer": "https://identity.example.test",
          "audience": "b",
          "org": "o",
          "brand": "b",
          "enabled": true
        },
        {
          "origin": "https://other.example.test",
          "issuer": "https://identity.example.test",
          "audience": "other",
          "org": "other",
          "brand": "a",
          "enabled": true
        }
      ],
      "grants": [
        {
          "issuer": "https://identity.example.test",
          "subject": "parent",
          "role": "org_admin",
          "org": "o",
          "brand": null,
          "client": null,
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "brandadmin",
          "role": "brand_admin",
          "org": "o",
          "brand": "a",
          "client": null,
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "operator",
          "role": "operator",
          "org": "o",
          "brand": "a",
          "client": "one",
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "customer",
          "role": "customer",
          "org": "o",
          "brand": "a",
          "client": "one",
          "enabled": false
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "customer2",
          "role": "customer",
          "org": "o",
          "brand": "a",
          "client": "two",
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "otheradmin",
          "role": "org_admin",
          "org": "other",
          "brand": null,
          "client": null,
          "enabled": true
        }
      ]
    }
  },
  {
    "name": "disabled client denied",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "parent",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": "one",
      "action": "view_client"
    },
    "expected": false,
    "snapshot": {
      "organizations": [
        {
          "org": "o",
          "enabled": true
        },
        {
          "org": "other",
          "enabled": true
        }
      ],
      "brands": [
        {
          "org": "o",
          "brand": "a",
          "enabled": true
        },
        {
          "org": "o",
          "brand": "b",
          "enabled": true
        },
        {
          "org": "other",
          "brand": "a",
          "enabled": true
        }
      ],
      "clients": [
        {
          "org": "o",
          "brand": "a",
          "client": "one",
          "enabled": false
        },
        {
          "org": "o",
          "brand": "a",
          "client": "two",
          "enabled": true
        },
        {
          "org": "o",
          "brand": "b",
          "client": "one",
          "enabled": true
        },
        {
          "org": "other",
          "brand": "a",
          "client": "one",
          "enabled": true
        }
      ],
      "hosts": [
        {
          "origin": "https://admin.example.test",
          "issuer": "https://identity.example.test",
          "audience": "admin",
          "org": "o",
          "brand": null,
          "enabled": true
        },
        {
          "origin": "https://a.example.test",
          "issuer": "https://identity.example.test",
          "audience": "a",
          "org": "o",
          "brand": "a",
          "enabled": true
        },
        {
          "origin": "https://b.example.test",
          "issuer": "https://identity.example.test",
          "audience": "b",
          "org": "o",
          "brand": "b",
          "enabled": true
        },
        {
          "origin": "https://other.example.test",
          "issuer": "https://identity.example.test",
          "audience": "other",
          "org": "other",
          "brand": "a",
          "enabled": true
        }
      ],
      "grants": [
        {
          "issuer": "https://identity.example.test",
          "subject": "parent",
          "role": "org_admin",
          "org": "o",
          "brand": null,
          "client": null,
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "brandadmin",
          "role": "brand_admin",
          "org": "o",
          "brand": "a",
          "client": null,
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "operator",
          "role": "operator",
          "org": "o",
          "brand": "a",
          "client": "one",
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "customer",
          "role": "customer",
          "org": "o",
          "brand": "a",
          "client": "one",
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "customer2",
          "role": "customer",
          "org": "o",
          "brand": "a",
          "client": "two",
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "otheradmin",
          "role": "org_admin",
          "org": "other",
          "brand": null,
          "client": null,
          "enabled": true
        }
      ]
    }
  },
  {
    "name": "disabled brand denied",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "parent",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": "one",
      "action": "view_client"
    },
    "expected": false,
    "snapshot": {
      "organizations": [
        {
          "org": "o",
          "enabled": true
        },
        {
          "org": "other",
          "enabled": true
        }
      ],
      "brands": [
        {
          "org": "o",
          "brand": "a",
          "enabled": false
        },
        {
          "org": "o",
          "brand": "b",
          "enabled": true
        },
        {
          "org": "other",
          "brand": "a",
          "enabled": true
        }
      ],
      "clients": [
        {
          "org": "o",
          "brand": "a",
          "client": "one",
          "enabled": true
        },
        {
          "org": "o",
          "brand": "a",
          "client": "two",
          "enabled": true
        },
        {
          "org": "o",
          "brand": "b",
          "client": "one",
          "enabled": true
        },
        {
          "org": "other",
          "brand": "a",
          "client": "one",
          "enabled": true
        }
      ],
      "hosts": [
        {
          "origin": "https://admin.example.test",
          "issuer": "https://identity.example.test",
          "audience": "admin",
          "org": "o",
          "brand": null,
          "enabled": true
        },
        {
          "origin": "https://a.example.test",
          "issuer": "https://identity.example.test",
          "audience": "a",
          "org": "o",
          "brand": "a",
          "enabled": true
        },
        {
          "origin": "https://b.example.test",
          "issuer": "https://identity.example.test",
          "audience": "b",
          "org": "o",
          "brand": "b",
          "enabled": true
        },
        {
          "origin": "https://other.example.test",
          "issuer": "https://identity.example.test",
          "audience": "other",
          "org": "other",
          "brand": "a",
          "enabled": true
        }
      ],
      "grants": [
        {
          "issuer": "https://identity.example.test",
          "subject": "parent",
          "role": "org_admin",
          "org": "o",
          "brand": null,
          "client": null,
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "brandadmin",
          "role": "brand_admin",
          "org": "o",
          "brand": "a",
          "client": null,
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "operator",
          "role": "operator",
          "org": "o",
          "brand": "a",
          "client": "one",
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "customer",
          "role": "customer",
          "org": "o",
          "brand": "a",
          "client": "one",
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "customer2",
          "role": "customer",
          "org": "o",
          "brand": "a",
          "client": "two",
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "otheradmin",
          "role": "org_admin",
          "org": "other",
          "brand": null,
          "client": null,
          "enabled": true
        }
      ]
    }
  },
  {
    "name": "disabled organization denied",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "parent",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": "one",
      "action": "view_client"
    },
    "expected": false,
    "snapshot": {
      "organizations": [
        {
          "org": "o",
          "enabled": false
        },
        {
          "org": "other",
          "enabled": true
        }
      ],
      "brands": [
        {
          "org": "o",
          "brand": "a",
          "enabled": true
        },
        {
          "org": "o",
          "brand": "b",
          "enabled": true
        },
        {
          "org": "other",
          "brand": "a",
          "enabled": true
        }
      ],
      "clients": [
        {
          "org": "o",
          "brand": "a",
          "client": "one",
          "enabled": true
        },
        {
          "org": "o",
          "brand": "a",
          "client": "two",
          "enabled": true
        },
        {
          "org": "o",
          "brand": "b",
          "client": "one",
          "enabled": true
        },
        {
          "org": "other",
          "brand": "a",
          "client": "one",
          "enabled": true
        }
      ],
      "hosts": [
        {
          "origin": "https://admin.example.test",
          "issuer": "https://identity.example.test",
          "audience": "admin",
          "org": "o",
          "brand": null,
          "enabled": true
        },
        {
          "origin": "https://a.example.test",
          "issuer": "https://identity.example.test",
          "audience": "a",
          "org": "o",
          "brand": "a",
          "enabled": true
        },
        {
          "origin": "https://b.example.test",
          "issuer": "https://identity.example.test",
          "audience": "b",
          "org": "o",
          "brand": "b",
          "enabled": true
        },
        {
          "origin": "https://other.example.test",
          "issuer": "https://identity.example.test",
          "audience": "other",
          "org": "other",
          "brand": "a",
          "enabled": true
        }
      ],
      "grants": [
        {
          "issuer": "https://identity.example.test",
          "subject": "parent",
          "role": "org_admin",
          "org": "o",
          "brand": null,
          "client": null,
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "brandadmin",
          "role": "brand_admin",
          "org": "o",
          "brand": "a",
          "client": null,
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "operator",
          "role": "operator",
          "org": "o",
          "brand": "a",
          "client": "one",
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "customer",
          "role": "customer",
          "org": "o",
          "brand": "a",
          "client": "one",
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "customer2",
          "role": "customer",
          "org": "o",
          "brand": "a",
          "client": "two",
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "otheradmin",
          "role": "org_admin",
          "org": "other",
          "brand": null,
          "client": null,
          "enabled": true
        }
      ]
    }
  },
  {
    "name": "disabled host denied",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "parent",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": "one",
      "action": "view_client"
    },
    "expected": false,
    "snapshot": {
      "organizations": [
        {
          "org": "o",
          "enabled": true
        },
        {
          "org": "other",
          "enabled": true
        }
      ],
      "brands": [
        {
          "org": "o",
          "brand": "a",
          "enabled": true
        },
        {
          "org": "o",
          "brand": "b",
          "enabled": true
        },
        {
          "org": "other",
          "brand": "a",
          "enabled": true
        }
      ],
      "clients": [
        {
          "org": "o",
          "brand": "a",
          "client": "one",
          "enabled": true
        },
        {
          "org": "o",
          "brand": "a",
          "client": "two",
          "enabled": true
        },
        {
          "org": "o",
          "brand": "b",
          "client": "one",
          "enabled": true
        },
        {
          "org": "other",
          "brand": "a",
          "client": "one",
          "enabled": true
        }
      ],
      "hosts": [
        {
          "origin": "https://admin.example.test",
          "issuer": "https://identity.example.test",
          "audience": "admin",
          "org": "o",
          "brand": null,
          "enabled": true
        },
        {
          "origin": "https://a.example.test",
          "issuer": "https://identity.example.test",
          "audience": "a",
          "org": "o",
          "brand": "a",
          "enabled": false
        },
        {
          "origin": "https://b.example.test",
          "issuer": "https://identity.example.test",
          "audience": "b",
          "org": "o",
          "brand": "b",
          "enabled": true
        },
        {
          "origin": "https://other.example.test",
          "issuer": "https://identity.example.test",
          "audience": "other",
          "org": "other",
          "brand": "a",
          "enabled": true
        }
      ],
      "grants": [
        {
          "issuer": "https://identity.example.test",
          "subject": "parent",
          "role": "org_admin",
          "org": "o",
          "brand": null,
          "client": null,
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "brandadmin",
          "role": "brand_admin",
          "org": "o",
          "brand": "a",
          "client": null,
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "operator",
          "role": "operator",
          "org": "o",
          "brand": "a",
          "client": "one",
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "customer",
          "role": "customer",
          "org": "o",
          "brand": "a",
          "client": "one",
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "customer2",
          "role": "customer",
          "org": "o",
          "brand": "a",
          "client": "two",
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "otheradmin",
          "role": "org_admin",
          "org": "other",
          "brand": null,
          "client": null,
          "enabled": true
        }
      ]
    }
  },
  {
    "name": "ambiguous duplicate host denied",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "parent",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": "one",
      "action": "view_client"
    },
    "expected": false,
    "snapshot": {
      "organizations": [
        {
          "org": "o",
          "enabled": true
        },
        {
          "org": "other",
          "enabled": true
        }
      ],
      "brands": [
        {
          "org": "o",
          "brand": "a",
          "enabled": true
        },
        {
          "org": "o",
          "brand": "b",
          "enabled": true
        },
        {
          "org": "other",
          "brand": "a",
          "enabled": true
        }
      ],
      "clients": [
        {
          "org": "o",
          "brand": "a",
          "client": "one",
          "enabled": true
        },
        {
          "org": "o",
          "brand": "a",
          "client": "two",
          "enabled": true
        },
        {
          "org": "o",
          "brand": "b",
          "client": "one",
          "enabled": true
        },
        {
          "org": "other",
          "brand": "a",
          "client": "one",
          "enabled": true
        }
      ],
      "hosts": [
        {
          "origin": "https://admin.example.test",
          "issuer": "https://identity.example.test",
          "audience": "admin",
          "org": "o",
          "brand": null,
          "enabled": true
        },
        {
          "origin": "https://a.example.test",
          "issuer": "https://identity.example.test",
          "audience": "a",
          "org": "o",
          "brand": "a",
          "enabled": true
        },
        {
          "origin": "https://b.example.test",
          "issuer": "https://identity.example.test",
          "audience": "b",
          "org": "o",
          "brand": "b",
          "enabled": true
        },
        {
          "origin": "https://other.example.test",
          "issuer": "https://identity.example.test",
          "audience": "other",
          "org": "other",
          "brand": "a",
          "enabled": true
        },
        {
          "origin": "https://a.example.test",
          "issuer": "https://identity.example.test",
          "audience": "a",
          "org": "o",
          "brand": "a",
          "enabled": true
        }
      ],
      "grants": [
        {
          "issuer": "https://identity.example.test",
          "subject": "parent",
          "role": "org_admin",
          "org": "o",
          "brand": null,
          "client": null,
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "brandadmin",
          "role": "brand_admin",
          "org": "o",
          "brand": "a",
          "client": null,
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "operator",
          "role": "operator",
          "org": "o",
          "brand": "a",
          "client": "one",
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "customer",
          "role": "customer",
          "org": "o",
          "brand": "a",
          "client": "one",
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "customer2",
          "role": "customer",
          "org": "o",
          "brand": "a",
          "client": "two",
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "otheradmin",
          "role": "org_admin",
          "org": "other",
          "brand": null,
          "client": null,
          "enabled": true
        }
      ]
    }
  },
  {
    "name": "ambiguous duplicate grant denied",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "parent",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": "one",
      "action": "view_client"
    },
    "expected": false,
    "snapshot": {
      "organizations": [
        {
          "org": "o",
          "enabled": true
        },
        {
          "org": "other",
          "enabled": true
        }
      ],
      "brands": [
        {
          "org": "o",
          "brand": "a",
          "enabled": true
        },
        {
          "org": "o",
          "brand": "b",
          "enabled": true
        },
        {
          "org": "other",
          "brand": "a",
          "enabled": true
        }
      ],
      "clients": [
        {
          "org": "o",
          "brand": "a",
          "client": "one",
          "enabled": true
        },
        {
          "org": "o",
          "brand": "a",
          "client": "two",
          "enabled": true
        },
        {
          "org": "o",
          "brand": "b",
          "client": "one",
          "enabled": true
        },
        {
          "org": "other",
          "brand": "a",
          "client": "one",
          "enabled": true
        }
      ],
      "hosts": [
        {
          "origin": "https://admin.example.test",
          "issuer": "https://identity.example.test",
          "audience": "admin",
          "org": "o",
          "brand": null,
          "enabled": true
        },
        {
          "origin": "https://a.example.test",
          "issuer": "https://identity.example.test",
          "audience": "a",
          "org": "o",
          "brand": "a",
          "enabled": true
        },
        {
          "origin": "https://b.example.test",
          "issuer": "https://identity.example.test",
          "audience": "b",
          "org": "o",
          "brand": "b",
          "enabled": true
        },
        {
          "origin": "https://other.example.test",
          "issuer": "https://identity.example.test",
          "audience": "other",
          "org": "other",
          "brand": "a",
          "enabled": true
        }
      ],
      "grants": [
        {
          "issuer": "https://identity.example.test",
          "subject": "parent",
          "role": "org_admin",
          "org": "o",
          "brand": null,
          "client": null,
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "brandadmin",
          "role": "brand_admin",
          "org": "o",
          "brand": "a",
          "client": null,
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "operator",
          "role": "operator",
          "org": "o",
          "brand": "a",
          "client": "one",
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "customer",
          "role": "customer",
          "org": "o",
          "brand": "a",
          "client": "one",
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "customer2",
          "role": "customer",
          "org": "o",
          "brand": "a",
          "client": "two",
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "otheradmin",
          "role": "org_admin",
          "org": "other",
          "brand": null,
          "client": null,
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "parent",
          "role": "org_admin",
          "org": "o",
          "brand": null,
          "client": null,
          "enabled": true
        }
      ]
    }
  },
  {
    "name": "orphaned grant denied",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "parent",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": "one",
      "action": "view_client"
    },
    "expected": false,
    "snapshot": {
      "organizations": [
        {
          "org": "o",
          "enabled": true
        },
        {
          "org": "other",
          "enabled": true
        }
      ],
      "brands": [
        {
          "org": "o",
          "brand": "a",
          "enabled": true
        },
        {
          "org": "o",
          "brand": "b",
          "enabled": true
        },
        {
          "org": "other",
          "brand": "a",
          "enabled": true
        }
      ],
      "clients": [
        {
          "org": "o",
          "brand": "a",
          "client": "one",
          "enabled": true
        },
        {
          "org": "o",
          "brand": "a",
          "client": "two",
          "enabled": true
        },
        {
          "org": "o",
          "brand": "b",
          "client": "one",
          "enabled": true
        },
        {
          "org": "other",
          "brand": "a",
          "client": "one",
          "enabled": true
        }
      ],
      "hosts": [
        {
          "origin": "https://admin.example.test",
          "issuer": "https://identity.example.test",
          "audience": "admin",
          "org": "o",
          "brand": null,
          "enabled": true
        },
        {
          "origin": "https://a.example.test",
          "issuer": "https://identity.example.test",
          "audience": "a",
          "org": "o",
          "brand": "a",
          "enabled": true
        },
        {
          "origin": "https://b.example.test",
          "issuer": "https://identity.example.test",
          "audience": "b",
          "org": "o",
          "brand": "b",
          "enabled": true
        },
        {
          "origin": "https://other.example.test",
          "issuer": "https://identity.example.test",
          "audience": "other",
          "org": "other",
          "brand": "a",
          "enabled": true
        }
      ],
      "grants": [
        {
          "issuer": "https://identity.example.test",
          "subject": "parent",
          "role": "org_admin",
          "org": "o",
          "brand": null,
          "client": null,
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "brandadmin",
          "role": "brand_admin",
          "org": "o",
          "brand": "a",
          "client": null,
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "operator",
          "role": "operator",
          "org": "o",
          "brand": "a",
          "client": "one",
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "customer",
          "role": "customer",
          "org": "o",
          "brand": "a",
          "client": "one",
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "customer2",
          "role": "customer",
          "org": "o",
          "brand": "a",
          "client": "two",
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "otheradmin",
          "role": "org_admin",
          "org": "other",
          "brand": null,
          "client": null,
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "stray",
          "role": "customer",
          "org": "o",
          "brand": "a",
          "client": "missing",
          "enabled": true
        }
      ]
    }
  },
  {
    "name": "raw email claim rejected",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "parent",
      "audience": "a",
      "kind": "human",
      "verified": true,
      "email": "admin@example.test"
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": "one",
      "action": "view_client"
    },
    "expected": false,
    "snapshot": null
  },
  {
    "name": "client scope omitted denied",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "customer",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test",
      "org": "o",
      "brand": "a",
      "client": null,
      "action": "view_client"
    },
    "expected": false,
    "snapshot": null
  },
  {
    "name": "same identity explicitly assigned second brand",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "brandadmin",
      "audience": "b",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://b.example.test",
      "org": "o",
      "brand": "b",
      "client": "one",
      "action": "view_client"
    },
    "expected": true,
    "snapshot": {
      "organizations": [
        {
          "org": "o",
          "enabled": true
        },
        {
          "org": "other",
          "enabled": true
        }
      ],
      "brands": [
        {
          "org": "o",
          "brand": "a",
          "enabled": true
        },
        {
          "org": "o",
          "brand": "b",
          "enabled": true
        },
        {
          "org": "other",
          "brand": "a",
          "enabled": true
        }
      ],
      "clients": [
        {
          "org": "o",
          "brand": "a",
          "client": "one",
          "enabled": true
        },
        {
          "org": "o",
          "brand": "a",
          "client": "two",
          "enabled": true
        },
        {
          "org": "o",
          "brand": "b",
          "client": "one",
          "enabled": true
        },
        {
          "org": "other",
          "brand": "a",
          "client": "one",
          "enabled": true
        }
      ],
      "hosts": [
        {
          "origin": "https://admin.example.test",
          "issuer": "https://identity.example.test",
          "audience": "admin",
          "org": "o",
          "brand": null,
          "enabled": true
        },
        {
          "origin": "https://a.example.test",
          "issuer": "https://identity.example.test",
          "audience": "a",
          "org": "o",
          "brand": "a",
          "enabled": true
        },
        {
          "origin": "https://b.example.test",
          "issuer": "https://identity.example.test",
          "audience": "b",
          "org": "o",
          "brand": "b",
          "enabled": true
        },
        {
          "origin": "https://other.example.test",
          "issuer": "https://identity.example.test",
          "audience": "other",
          "org": "other",
          "brand": "a",
          "enabled": true
        }
      ],
      "grants": [
        {
          "issuer": "https://identity.example.test",
          "subject": "parent",
          "role": "org_admin",
          "org": "o",
          "brand": null,
          "client": null,
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "brandadmin",
          "role": "brand_admin",
          "org": "o",
          "brand": "a",
          "client": null,
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "operator",
          "role": "operator",
          "org": "o",
          "brand": "a",
          "client": "one",
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "customer",
          "role": "customer",
          "org": "o",
          "brand": "a",
          "client": "one",
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "customer2",
          "role": "customer",
          "org": "o",
          "brand": "a",
          "client": "two",
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "otheradmin",
          "role": "org_admin",
          "org": "other",
          "brand": null,
          "client": null,
          "enabled": true
        },
        {
          "issuer": "https://identity.example.test",
          "subject": "brandadmin",
          "role": "brand_admin",
          "org": "o",
          "brand": "b",
          "client": null,
          "enabled": true
        }
      ]
    }
  },
  {
    "name": "request origin with path denied",
    "principal": {
      "issuer": "https://identity.example.test",
      "subject": "parent",
      "audience": "a",
      "kind": "human",
      "verified": true
    },
    "request": {
      "origin": "https://a.example.test/client/one",
      "org": "o",
      "brand": "a",
      "client": "one",
      "action": "view_client"
    },
    "expected": false,
    "snapshot": null
  }
];
for (const c of cases) test(c.name,()=>assert.equal(authorizeHierarchy(c.snapshot??base,c.principal,c.request),c.expected));
