import { SBOMListItem } from '../../core/api.models';

export interface DocumentVersionGroup {
  version: string;
  documents: SBOMListItem[];
}

export function groupDocumentsByVersion(documents: SBOMListItem[]): DocumentVersionGroup[] {
  const groups = new Map<string, SBOMListItem[]>();
  for (const document of documents) {
    const version = document.document_version || '';
    const group = groups.get(version);
    if (group) group.push(document);
    else groups.set(version, [document]);
  }
  return Array.from(groups, ([version, documents]) => ({ version, documents }));
}
