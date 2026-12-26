/** Half-open byte range `[offset, offset + length)` within a packet buffer. */
export interface ByteRange {
  readonly offset: number;
  readonly length: number;
}

/** Hierarchical L2-L7 protocol dissection tree node. */
export interface DissectionNode {
  readonly id: string;
  readonly label: string;
  readonly value?: string;
  readonly layer?: string;
  readonly offset: number;
  readonly length: number;
  readonly children?: readonly DissectionNode[];
}

/** Configuration options for {@link createDissectionTree}. */
export interface DissectionTreeOptions {
  readonly nodes: readonly DissectionNode[];
  readonly selectedId?: string | null;
  readonly initialExpandedIds?: readonly string[];
  readonly expandTopLevel?: boolean;
  readonly doc?: Document;
  readonly onSelect?: (node: DissectionNode, range: ByteRange) => void;
}

/** Imperative handle returned by {@link createDissectionTree}. */
export interface DissectionTreeHandle {
  readonly root: HTMLElement;
  setNodes(nodes: readonly DissectionNode[]): void;
  setSelectedId(id: string | null): void;
  toggleExpanded(id: string): void;
  expandAll(): void;
  collapseAll(): void;
  isExpanded(id: string): boolean;
  dispose(): void;
}

/**
 * Finds the deepest node in `nodes` whose `[offset, offset + length)` byte
 * range contains `byteOffset`.
 */
export function findDeepestNodeAtOffset(
  nodes: readonly DissectionNode[],
  byteOffset: number,
): DissectionNode | null {
  if (!Number.isFinite(byteOffset) || byteOffset < 0) {
    return null;
  }

  for (const node of nodes) {
    if (node.length <= 0) {
      continue;
    }
    if (byteOffset >= node.offset && byteOffset < node.offset + node.length) {
      if (node.children !== undefined && node.children.length > 0) {
        const deeper = findDeepestNodeAtOffset(node.children, byteOffset);
        if (deeper !== null) {
          return deeper;
        }
      }
      return node;
    }
  }
  return null;
}

function collectAllExpandableIds(
  nodes: readonly DissectionNode[],
  out: Set<string>,
): void {
  for (const node of nodes) {
    if (node.children !== undefined && node.children.length > 0) {
      out.add(node.id);
      collectAllExpandableIds(node.children, out);
    }
  }
}

/**
 * Creates a collapsible L2-L7 protocol dissection tree where every node
 * exposes its `[offset, length)` byte range and notifies `onSelect` on click.
 */
export function createDissectionTree(
  container: HTMLElement,
  options: DissectionTreeOptions,
): DissectionTreeHandle {
  const doc = options.doc ?? document;
  const expandTopLevel = options.expandTopLevel ?? true;

  let nodes: readonly DissectionNode[] = options.nodes;
  let selectedId: string | null = options.selectedId ?? null;
  const expandedIds = new Set<string>(options.initialExpandedIds ?? []);
  if (expandTopLevel && options.initialExpandedIds === undefined) {
    for (const node of nodes) {
      if (node.children !== undefined && node.children.length > 0) {
        expandedIds.add(node.id);
      }
    }
  }
  let disposed = false;

  const root = doc.createElement('section');
  root.className = 'inspector-dissection-tree';
  root.setAttribute('aria-label', 'Protocol dissection tree');

  const panelHeader = doc.createElement('div');
  panelHeader.className = 'dissection-tree-header';

  const panelTitle = doc.createElement('span');
  panelTitle.className = 'dissection-tree-title';
  panelTitle.textContent = 'Packet Details';

  const panelActions = doc.createElement('div');
  panelActions.className = 'dissection-tree-actions';

  const expandAllBtn = doc.createElement('button');
  expandAllBtn.type = 'button';
  expandAllBtn.className = 'dissection-tree-btn dissection-tree-btn--expand';
  expandAllBtn.textContent = 'Expand All';

  const collapseAllBtn = doc.createElement('button');
  collapseAllBtn.type = 'button';
  collapseAllBtn.className = 'dissection-tree-btn dissection-tree-btn--collapse';
  collapseAllBtn.textContent = 'Collapse All';

  panelActions.append(expandAllBtn, collapseAllBtn);
  panelHeader.append(panelTitle, panelActions);

  const treeEl = doc.createElement('div');
  treeEl.className = 'dissection-tree-list';
  treeEl.setAttribute('role', 'tree');

  root.append(panelHeader, treeEl);
  container.append(root);

  const renderNode = (
    node: DissectionNode,
    depth: number,
    out: HTMLElement[],
  ): void => {
    const hasChildren = node.children !== undefined && node.children.length > 0;
    const isExpanded = hasChildren && expandedIds.has(node.id);
    const isSelected = selectedId === node.id;

    const item = doc.createElement('div');
    item.className = 'dissection-node';
    if (isSelected) {
      item.classList.add('dissection-node--selected');
    }
    item.setAttribute('role', 'treeitem');
    item.setAttribute('aria-level', String(depth + 1));
    item.setAttribute('aria-selected', String(isSelected));
    if (hasChildren) {
      item.setAttribute('aria-expanded', String(isExpanded));
    }
    item.dataset.nodeId = node.id;
    item.dataset.offset = String(node.offset);
    item.dataset.length = String(node.length);
    item.style.paddingLeft = `${depth * 16 + 8}px`;

    const toggleBtn = doc.createElement('button');
    toggleBtn.type = 'button';
    toggleBtn.className = 'tree-toggle';
    toggleBtn.tabIndex = -1;
    if (hasChildren) {
      toggleBtn.textContent = isExpanded ? '▾' : '▸';
      toggleBtn.setAttribute(
        'aria-label',
        `${isExpanded ? 'Collapse' : 'Expand'} ${node.label}`,
      );
      toggleBtn.addEventListener('click', (event: Event) => {
        event.stopPropagation();
        if (disposed) {
          return;
        }
        if (expandedIds.has(node.id)) {
          expandedIds.delete(node.id);
        } else {
          expandedIds.add(node.id);
        }
        render();
      });
    } else {
      toggleBtn.classList.add('tree-toggle--leaf');
      toggleBtn.textContent = '•';
      toggleBtn.disabled = true;
    }

    item.append(toggleBtn);

    if (node.layer !== undefined && node.layer.length > 0) {
      const normalizedLayer = node.layer
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9_-]/g, '');
      const layerBadge = doc.createElement('span');
      layerBadge.className = normalizedLayer.length > 0
        ? `dissection-layer-badge dissection-layer-badge--${normalizedLayer}`
        : 'dissection-layer-badge';
      if (normalizedLayer.length > 0) {
        layerBadge.dataset.layer = normalizedLayer;
      }
      layerBadge.textContent = node.layer;
      item.append(layerBadge);
    }

    const labelSpan = doc.createElement('span');
    labelSpan.className = 'dissection-label';
    labelSpan.textContent = node.label;
    item.append(labelSpan);

    if (node.value !== undefined && node.value.length > 0) {
      const valueSpan = doc.createElement('span');
      valueSpan.className = 'dissection-value';
      valueSpan.textContent = `: ${node.value}`;
      item.append(valueSpan);
    }

    const rangeBadge = doc.createElement('span');
    rangeBadge.className = 'dissection-range';
    rangeBadge.textContent = `[${node.offset}..${node.offset + node.length})`;
    item.append(rangeBadge);

    item.addEventListener('click', () => {
      if (disposed) {
        return;
      }
      selectedId = node.id;
      render();
      options.onSelect?.(node, { offset: node.offset, length: node.length });
    });

    out.push(item);

    if (hasChildren && isExpanded && node.children !== undefined) {
      for (const child of node.children) {
        renderNode(child, depth + 1, out);
      }
    }
  };

  const render = (): void => {
    const rendered: HTMLElement[] = [];
    for (const node of nodes) {
      renderNode(node, 0, rendered);
    }
    treeEl.replaceChildren(...rendered);
  };

  const expandAll = (): void => {
    if (disposed) {
      return;
    }
    collectAllExpandableIds(nodes, expandedIds);
    render();
  };

  const collapseAll = (): void => {
    if (disposed) {
      return;
    }
    expandedIds.clear();
    render();
  };

  expandAllBtn.addEventListener('click', expandAll);
  collapseAllBtn.addEventListener('click', collapseAll);

  render();

  return {
    root,
    setNodes: (nextNodes: readonly DissectionNode[]) => {
      if (disposed) {
        return;
      }
      nodes = nextNodes;
      expandedIds.clear();
      if (expandTopLevel) {
        for (const node of nodes) {
          if (node.children !== undefined && node.children.length > 0) {
            expandedIds.add(node.id);
          }
        }
      }
      render();
    },
    setSelectedId: (id: string | null) => {
      if (disposed) {
        return;
      }
      selectedId = id;
      render();
    },
    toggleExpanded: (id: string) => {
      if (disposed) {
        return;
      }
      if (expandedIds.has(id)) {
        expandedIds.delete(id);
      } else {
        expandedIds.add(id);
      }
      render();
    },
    expandAll,
    collapseAll,
    isExpanded: (id: string) => expandedIds.has(id),
    dispose: () => {
      if (disposed) {
        return;
      }
      disposed = true;
      expandAllBtn.removeEventListener('click', expandAll);
      collapseAllBtn.removeEventListener('click', collapseAll);
      root.remove();
    },
  };
}
