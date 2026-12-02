import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import type { SimulationApi } from "../api/simulations";
import type { AttackCatalogStatus } from "../api/types";
import { MeshPage } from "./MeshPage";

const catalog = (over: Partial<AttackCatalogStatus> = {}): AttackCatalogStatus => ({
  available: true, domain: "enterprise-attack", version: "16.1", techniques: 600, source_url: null, source_sha256: null, built_at: null, age_days: 12, error: null, ...over,
});

function fakeApi(attackCatalog: () => Promise<AttackCatalogStatus>): SimulationApi {
  return {
    attackCatalog,
    meshIncidents: () => Promise.resolve({ incidents: [], total: 0 }),
    meshAudit: () => Promise.resolve({ intact: true, total: 3, events: [] }),
    meshStatus: () => Promise.resolve({ configured: false, data_source: "lab-fixture", policy: null }),
  } as unknown as SimulationApi;
}

afterEach(cleanup);

describe("MeshPage ATT&CK catalog status line", () => {
  it("shows the catalog version and age when available", async () => {
    render(<MeshPage api={fakeApi(() => Promise.resolve(catalog()))} canOperate={false} />);
    expect(await screen.findByText("ATT&CK catalog: 16.1, 12 days old.")).toBeInTheDocument();
  });

  it("omits the age when unknown and names a missing version", async () => {
    render(<MeshPage api={fakeApi(() => Promise.resolve(catalog({ version: null, age_days: null })))} canOperate={false} />);
    expect(await screen.findByText("ATT&CK catalog: unknown version.")).toBeInTheDocument();
  });

  it("says the catalog is not loaded when unavailable", async () => {
    render(<MeshPage api={fakeApi(() => Promise.resolve(catalog({ available: false, version: null, age_days: null, error: "missing" })))} canOperate={false} />);
    expect(await screen.findByText("ATT&CK catalog: not loaded.")).toBeInTheDocument();
  });

  it("still renders the page when the catalog request rejects", async () => {
    render(<MeshPage api={fakeApi(() => Promise.reject(new Error("down")))} canOperate={false} />);
    expect(await screen.findByText("ATT&CK catalog: not loaded.")).toBeInTheDocument();
    expect(screen.getByText(/Audit chain verified \(3 events\)/)).toBeInTheDocument();
    expect(screen.getByText(/No incidents yet/)).toBeInTheDocument();
  });

  it("still renders the page when the catalog call throws synchronously", async () => {
    render(<MeshPage api={fakeApi(() => { throw new Error("sync"); })} canOperate={false} />);
    expect(await screen.findByText("ATT&CK catalog: not loaded.")).toBeInTheDocument();
    expect(screen.getByText(/No incidents yet/)).toBeInTheDocument();
  });
});
