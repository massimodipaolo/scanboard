/**
 * What scanboard reads from a .NET project to audit it: the JSON of `dotnet list package --vulnerable
 * --include-transitive --format json`, and whether a project is a test project. Pure functions, tested on recorded
 * output (test/samples/dotnet-list-vulnerable.json); the commands run in run.mts (auditDotnet).
 */

export interface DotnetListReport {
  version?: number;
  projects: {
    path: string;
    frameworks?: {
      framework: string;
      topLevelPackages?: DotnetPackage[];
      transitivePackages?: DotnetPackage[];
    }[];
  }[];
}
interface DotnetPackage {
  id: string;
  requestedVersion?: string;
  resolvedVersion?: string;
  vulnerabilities?: { severity: string; advisoryurl: string }[];
}

/** One advisory on one package (at one resolved version), with every project and framework it shows up in. */
export interface DotnetVulnerability {
  advisory: string;
  advisoryUrl: string;
  /** Low, Moderate, High, Critical, as NuGet gives it */
  severity: string;
  package: string;
  version: string;
  /** project files, as the report gives them (absolute) */
  projects: string[];
  frameworks: string[];
  /** a project references it directly (a PackageReference), not only through another package */
  direct: boolean;
}

/** The GHSA ID at the end of an advisory URL (https://github.com/advisories/GHSA-…), else the URL itself. */
export const advisoryOf = (url: string) => /(GHSA(-[0-9a-z]{4}){3})\/?$/i.exec(url)?.[1] ?? url;

/** Every advisory and package in the report, merged across projects and frameworks. */
export function dotnetVulnerabilities(report: DotnetListReport): DotnetVulnerability[] {
  const byKey = new Map<string, DotnetVulnerability>();
  for (const project of report.projects ?? []) {
    for (const fw of project.frameworks ?? []) {
      for (const [direct, packages] of [
        [true, fw.topLevelPackages ?? []],
        [false, fw.transitivePackages ?? []],
      ] as const) {
        for (const pkg of packages) {
          for (const v of pkg.vulnerabilities ?? []) {
            const advisory = advisoryOf(v.advisoryurl);
            const version = pkg.resolvedVersion ?? pkg.requestedVersion ?? '?';
            const key = `${advisory}\0${pkg.id.toLowerCase()}\0${version}`;
            const seen = byKey.get(key);
            if (!seen)
              byKey.set(key, {
                advisory,
                advisoryUrl: v.advisoryurl,
                severity: v.severity,
                package: pkg.id,
                version,
                projects: [project.path],
                frameworks: [fw.framework],
                direct,
              });
            else {
              if (!seen.projects.includes(project.path)) seen.projects.push(project.path);
              if (!seen.frameworks.includes(fw.framework)) seen.frameworks.push(fw.framework);
              seen.direct ||= direct;
            }
          }
        }
      }
    }
  }
  return [...byKey.values()];
}

/**
 * A test project, from its project file: `<IsTestProject>true</IsTestProject>`, or a reference to
 * Microsoft.NET.Test.Sdk (what `dotnet new xunit`, `nunit` and `mstest` write).
 */
export const isTestProject = (projectFileText: string) =>
  /<IsTestProject>\s*true\s*<\/IsTestProject>/i.test(projectFileText) ||
  /<PackageReference\s+Include\s*=\s*"Microsoft\.NET\.Test\.Sdk"/i.test(projectFileText);
