// Copyright 2014-2017 The html5ever Project Developers.
// Copyright Michael Howell and others.
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

#![allow(missing_docs)]

//! A simple reference-counted DOM.
//!
//! This is sufficient as a static parse tree, but don't build a
//! web browser using it. :)
//!
//! A DOM is a [tree structure] with ordered children that can be represented in an XML-like
//! format. For example, the following graph
//!
//! ```text
//! div
//!  +- "text node"
//!  +- span
//! ```
//! in HTML would be serialized as
//!
//! ```html
//! <div>text node<span></span></div>
//! ```
//!
//! See the [document object model article on wikipedia][dom wiki] for more information.
//!
//! This implementation stores the information associated with each node once, and then hands out
//! refs to children. The nodes themselves are reference-counted to avoid copying - you can create
//! a new ref and then a node will outlive the document. Nodes own their children and siblings,
//! but only have weak references to their parents.
//!
//! [tree structure]: https://en.wikipedia.org/wiki/Tree_(data_structure)
//! [dom wiki]: https://en.wikipedia.org/wiki/Document_Object_Model

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{HashSet, VecDeque};
use std::default::Default;
use std::fmt;
use std::io;
use std::rc::{Rc, Weak};

use html5ever::tendril::StrTendril;

use html5ever::interface::tree_builder;
use html5ever::interface::tree_builder::{ElementFlags, NodeOrText, QuirksMode, TreeSink};
use html5ever::serialize::TraversalScope;
use html5ever::serialize::TraversalScope::{ChildrenOnly, IncludeNode};
use html5ever::serialize::{Serialize, Serializer};
use html5ever::Attribute;
use html5ever::ExpandedName;
use html5ever::QualName;

/// The different kinds of nodes in the DOM.
#[derive(Clone, Debug)]
pub enum NodeData {
    /// The `Document` itself - the root node of a HTML document.
    Document,

    /// A `DOCTYPE` with name, public id, and system id. See
    /// [document type declaration on wikipedia][dtd wiki].
    ///
    /// [dtd wiki]: https://en.wikipedia.org/wiki/Document_type_declaration
    Doctype { name: StrTendril },

    /// A text node.
    Text { contents: RefCell<StrTendril> },

    /// A comment.
    Comment { contents: StrTendril },

    /// An element with attributes.
    Element {
        name: QualName,
        attrs: RefCell<Vec<Attribute>>,

        /// For HTML \<template\> elements, the [template contents].
        ///
        /// [template contents]: https://html.spec.whatwg.org/multipage/#template-contents
        template_contents: RefCell<Option<Handle>>,

        /// Whether the node is a [HTML integration point].
        ///
        /// [HTML integration point]: https://html.spec.whatwg.org/multipage/#html-integration-point
        mathml_annotation_xml_integration_point: bool,
    },

    /// A Processing instruction.
    ProcessingInstruction {
        target: StrTendril,
        contents: StrTendril,
    },
}

/// A DOM node.
pub struct Node {
    /// Parent node.
    pub parent: Cell<Option<WeakHandle>>,
    /// First child node, if any, of this node.
    pub first_child: Cell<Option<Handle>>,
    /// Next sibling, if any, of this node.
    pub next_sibling: Cell<Option<Handle>>,
    /// Last child node, if any, of this node.
    pub last_child: Cell<Option<Handle>>,
    /// Previous sibling, if any, of this node.
    pub prev_sibling: Cell<Option<Handle>>,
    /// Represents this node's data.
    pub data: NodeData,
}

impl Node {
    /// Create a new node from its contents
    pub fn new(data: NodeData) -> Rc<Self> {
        Rc::new(Node {
            data,
            parent: Cell::new(None),
            first_child: Cell::new(None),
            next_sibling: Cell::new(None),
            last_child: Cell::new(None),
            prev_sibling: Cell::new(None),
        })
    }
}

impl Node {
    pub fn drain_children(&self, result: &mut Vec<Handle>) {
        while let Some(first_child) = self.first_child.replace(None) {
            self.first_child.set(first_child.next_sibling.replace(None));
            assert!(first_child.parent.replace(None).is_some());
            first_child.prev_sibling.replace(None);
            first_child.next_sibling.replace(None);
            result.push(first_child);
        }
        self.last_child.replace(None);
    }

    pub fn walk_children(&self) -> impl Iterator<Item = Handle> {
        struct WalkChildren(Option<Handle>);
        impl Iterator for WalkChildren {
            type Item = Handle;
            fn next(&mut self) -> Option<Handle> {
                let this = self.0.clone();
                if let Some(this) = &this {
                    let next = this.next_sibling.replace(None);
                    if let Some(next) = &next {
                        this.next_sibling.set(Some(next.clone()));
                    }
                    self.0 = next;
                }
                this
            }
        }
        let first = self.first_child.replace(None);
        if let Some(first) = &first {
            self.first_child.replace(Some(first.clone()));
        }
        WalkChildren(first)
    }

    pub fn walk_children_rev(&self) -> impl Iterator<Item = Handle> {
        struct WalkChildrenRev(Option<Handle>);
        impl Iterator for WalkChildrenRev {
            type Item = Handle;
            fn next(&mut self) -> Option<Handle> {
                let this = self.0.clone();
                if let Some(this) = &this {
                    let prev = this.prev_sibling.replace(None);
                    if let Some(prev) = &prev {
                        this.prev_sibling.set(Some(prev.clone()));
                    }
                    self.0 = prev;
                }
                this
            }
        }
        let last = self.last_child.replace(None);
        if let Some(last) = &last {
            self.last_child.replace(Some(last.clone()));
        }
        WalkChildrenRev(last)
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let mut nodes = Vec::new();
        self.drain_children(&mut nodes);
        while let Some(node) = nodes.pop() {
            node.drain_children(&mut nodes);
            if let NodeData::Element {
                ref template_contents,
                ..
            } = node.data
            {
                if let Some(template_contents) = template_contents.borrow_mut().take() {
                    nodes.push(template_contents);
                }
            }
        }
    }
}

impl fmt::Debug for Node {
    fn fmt(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
        fmt.debug_struct("Node")
            .field("data", &self.data)
            .field("children", &self.walk_children().collect::<Vec<_>>())
            .finish()
    }
}

/// Reference to a DOM node.
pub type Handle = Rc<Node>;

/// Weak reference to a DOM node, used for parent pointers.
pub type WeakHandle = Weak<Node>;

/// Append a parentless node to another nodes' children
fn append(new_parent: &Handle, child: Handle) {
    let previous_parent = child.parent.replace(Some(Rc::downgrade(new_parent)));
    // Invariant: child cannot have existing parent
    assert!(previous_parent.is_none());

    assert!(child.prev_sibling.replace(None).is_none());
    assert!(child.next_sibling.replace(None).is_none());

    let old_last_child = new_parent.last_child.replace(None);
    if let Some(old_last_child) = old_last_child {
        let old_last_childs_next_sibling = old_last_child.next_sibling.replace(Some(child.clone()));
        assert!(old_last_childs_next_sibling.is_none());
        let old_prev_sibling = child.prev_sibling.replace(Some(old_last_child));
        assert!(old_prev_sibling.is_none());
    } else {
        let old_first_child = new_parent.first_child.replace(Some(child.clone()));
        assert!(old_first_child.is_none());
    }
    let old_last_child = new_parent.last_child.replace(Some(child));
    assert!(old_last_child.is_none());
}

fn append_to_existing_text(prev: &Handle, text: &str) -> bool {
    match prev.data {
        NodeData::Text { ref contents } => {
            contents.borrow_mut().push_slice(text);
            true
        }
        _ => false,
    }
}

fn remove_from_parent(target: &Handle) {
    if let Some(parent) = target
        .parent
        .replace(None)
        .and_then(|parent| parent.upgrade())
    {
        let prev_sibling = target.prev_sibling.replace(None);
        let next_sibling = target.next_sibling.replace(None);
        match (prev_sibling, next_sibling) {
            (None, None) => {
                assert!(Rc::ptr_eq(
                    &parent.first_child.replace(None).unwrap(),
                    target
                ));
                assert!(Rc::ptr_eq(
                    &parent.last_child.replace(None).unwrap(),
                    target
                ));
            }
            (None, Some(next_sibling)) => {
                assert!(Rc::ptr_eq(
                    &next_sibling.prev_sibling.replace(None).unwrap(),
                    target
                ));
                assert!(Rc::ptr_eq(
                    &parent.first_child.replace(Some(next_sibling)).unwrap(),
                    target
                ));
            }
            (Some(prev_sibling), None) => {
                assert!(Rc::ptr_eq(
                    &prev_sibling.next_sibling.replace(None).unwrap(),
                    target
                ));
                assert!(Rc::ptr_eq(
                    &parent.last_child.replace(Some(prev_sibling)).unwrap(),
                    target
                ));
            }
            (Some(prev_sibling), Some(next_sibling)) => {
                assert!(Rc::ptr_eq(
                    &prev_sibling
                        .next_sibling
                        .replace(Some(next_sibling.clone()))
                        .unwrap(),
                    target
                ));
                assert!(Rc::ptr_eq(
                    &next_sibling
                        .prev_sibling
                        .replace(Some(prev_sibling))
                        .unwrap(),
                    target
                ));
            }
        }
    }
}

/// The DOM itself; the result of parsing.
pub struct RcDom {
    /// The `Document` itself.
    pub document: Handle,

    /// Errors that occurred during parsing.
    pub errors: RefCell<Vec<Cow<'static, str>>>,

    /// The document's quirks mode.
    pub quirks_mode: Cell<QuirksMode>,
}

impl TreeSink for RcDom {
    type Output = Self;
    fn finish(self) -> Self {
        self
    }

    type Handle = Handle;

    type ElemName<'a> = ExpandedName<'a>;

    fn parse_error(&self, msg: Cow<'static, str>) {
        self.errors.borrow_mut().push(msg);
    }

    fn get_document(&self) -> Handle {
        self.document.clone()
    }

    fn get_template_contents(&self, target: &Handle) -> Handle {
        if let NodeData::Element {
            ref template_contents,
            ..
        } = target.data
        {
            template_contents
                .borrow()
                .as_ref()
                .expect("not a template element!")
                .clone()
        } else {
            panic!("not a template element!")
        }
    }

    fn set_quirks_mode(&self, mode: QuirksMode) {
        self.quirks_mode.set(mode);
    }

    fn same_node(&self, x: &Handle, y: &Handle) -> bool {
        Rc::ptr_eq(x, y)
    }

    fn elem_name<'a>(&self, target: &'a Handle) -> ExpandedName<'a> {
        return match target.data {
            NodeData::Element { ref name, .. } => name.expanded(),
            _ => panic!("not an element!"),
        };
    }

    fn create_element(&self, name: QualName, attrs: Vec<Attribute>, flags: ElementFlags) -> Handle {
        Node::new(NodeData::Element {
            name,
            attrs: RefCell::new(attrs),
            template_contents: RefCell::new(if flags.template {
                Some(Node::new(NodeData::Document))
            } else {
                None
            }),
            mathml_annotation_xml_integration_point: flags.mathml_annotation_xml_integration_point,
        })
    }

    fn create_comment(&self, text: StrTendril) -> Handle {
        Node::new(NodeData::Comment { contents: text })
    }

    fn create_pi(&self, target: StrTendril, data: StrTendril) -> Handle {
        Node::new(NodeData::ProcessingInstruction {
            target,
            contents: data,
        })
    }

    fn append(&self, parent: &Handle, child: NodeOrText<Handle>) {
        // Append to an existing Text node if we have one.
        if let NodeOrText::AppendText(ref text) = child {
            if let Some(h) = parent.last_child.replace(None) {
                if append_to_existing_text(&h, text) {
                    parent.last_child.set(Some(h));
                    return;
                }
                parent.last_child.set(Some(h));
            }
        }

        append(
            parent,
            match child {
                NodeOrText::AppendText(text) => Node::new(NodeData::Text {
                    contents: RefCell::new(text),
                }),
                NodeOrText::AppendNode(node) => node,
            },
        );
    }

    fn append_before_sibling(&self, sibling: &Handle, child: NodeOrText<Handle>) {
        let parent = {
            let parent = sibling
                .parent
                .replace(None)
                .expect("append_before_sibling called on node without parent");
            sibling.parent.set(Some(parent.clone()));
            parent.upgrade().expect("parent was dropped at some point")
        };

        let prev_sibling = {
            let prev_sibling = sibling.prev_sibling.replace(None);
            if let Some(prev_sibling) = &prev_sibling {
                sibling.prev_sibling.set(Some(prev_sibling.clone()));
            }
            prev_sibling
        };

        let child = match (child, &prev_sibling) {
            // No previous node.
            (NodeOrText::AppendText(text), None) => Node::new(NodeData::Text {
                contents: RefCell::new(text),
            }),

            // Look for a text node before the insertion point.
            (NodeOrText::AppendText(text), Some(prev_sibling)) => {
                if append_to_existing_text(prev_sibling, &text) {
                    return;
                }
                Node::new(NodeData::Text {
                    contents: RefCell::new(text),
                })
            }

            // The tree builder promises we won't have a text node after
            // the insertion point.

            // Any other kind of node.
            (NodeOrText::AppendNode(node), _) => node,
        };

        remove_from_parent(&child);

        child.parent.set(Some(Rc::downgrade(&parent)));
        assert!(child.next_sibling.replace(Some(sibling.clone())).is_none());
        if let Some(prev_sibling) = prev_sibling {
            assert!(Rc::ptr_eq(
                &prev_sibling
                    .next_sibling
                    .replace(Some(child.clone()))
                    .unwrap(),
                &sibling
            ));
            assert!(Rc::ptr_eq(
                &sibling.prev_sibling.replace(Some(child.clone())).unwrap(),
                &prev_sibling
            ));
            assert!(child.prev_sibling.replace(Some(prev_sibling)).is_none());
        } else {
            assert!(Rc::ptr_eq(
                &parent.first_child.replace(Some(child.clone())).unwrap(),
                &sibling
            ));
            assert!(sibling.prev_sibling.replace(Some(child)).is_none());
        }
    }

    fn append_based_on_parent_node(
        &self,
        element: &Self::Handle,
        prev_element: &Self::Handle,
        child: NodeOrText<Self::Handle>,
    ) {
        let parent = element.parent.take();
        let has_parent = parent.is_some();
        element.parent.set(parent);

        if has_parent {
            self.append_before_sibling(element, child);
        } else {
            self.append(prev_element, child);
        }
    }

    fn append_doctype_to_document(
        &self,
        name: StrTendril,
        _public_id: StrTendril,
        _system_id: StrTendril,
    ) {
        append(&self.document, Node::new(NodeData::Doctype { name }));
    }

    fn add_attrs_if_missing(&self, target: &Handle, attrs: Vec<Attribute>) {
        let mut existing = if let NodeData::Element { ref attrs, .. } = target.data {
            attrs.borrow_mut()
        } else {
            panic!("not an element")
        };

        let existing_names = existing
            .iter()
            .map(|e| e.name.clone())
            .collect::<HashSet<_>>();
        existing.extend(
            attrs
                .into_iter()
                .filter(|attr| !existing_names.contains(&attr.name)),
        );
    }

    fn remove_from_parent(&self, target: &Handle) {
        remove_from_parent(target);
    }

    fn reparent_children(&self, node: &Handle, new_parent: &Handle) {
        let mut children = Vec::new();
        node.drain_children(&mut children);
        for child in children.into_iter() {
            append(new_parent, child);
        }
    }

    fn is_mathml_annotation_xml_integration_point(&self, target: &Handle) -> bool {
        if let NodeData::Element {
            mathml_annotation_xml_integration_point,
            ..
        } = target.data
        {
            mathml_annotation_xml_integration_point
        } else {
            panic!("not an element!")
        }
    }
}

impl Default for RcDom {
    fn default() -> RcDom {
        RcDom {
            document: Node::new(NodeData::Document),
            errors: vec![].into(),
            quirks_mode: tree_builder::NoQuirks.into(),
        }
    }
}

enum SerializeOp {
    Open(Handle),
    Close(QualName),
}

pub struct SerializableHandle(Handle);

impl From<Handle> for SerializableHandle {
    fn from(h: Handle) -> SerializableHandle {
        SerializableHandle(h)
    }
}

impl Serialize for SerializableHandle {
    fn serialize<S>(&self, serializer: &mut S, traversal_scope: TraversalScope) -> io::Result<()>
    where
        S: Serializer,
    {
        let mut ops = VecDeque::new();
        match traversal_scope {
            IncludeNode => ops.push_back(SerializeOp::Open(self.0.clone())),
            ChildrenOnly(_) => ops.extend(self.0.walk_children().map(SerializeOp::Open)),
        }

        while let Some(op) = ops.pop_front() {
            match op {
                SerializeOp::Open(handle) => match handle.data {
                    NodeData::Element {
                        ref name,
                        ref attrs,
                        ..
                    } => {
                        serializer.start_elem(
                            name.clone(),
                            attrs.borrow().iter().map(|at| (&at.name, &at.value[..])),
                        )?;

                        ops.reserve(1 + handle.walk_children().count());
                        ops.push_front(SerializeOp::Close(name.clone()));

                        for child in handle.walk_children_rev() {
                            ops.push_front(SerializeOp::Open(child.clone()));
                        }
                    }

                    NodeData::Doctype { ref name, .. } => serializer.write_doctype(name)?,

                    NodeData::Text { ref contents } => serializer.write_text(&contents.borrow())?,

                    NodeData::Comment { ref contents } => serializer.write_comment(contents)?,

                    NodeData::ProcessingInstruction {
                        ref target,
                        ref contents,
                    } => serializer.write_processing_instruction(target, contents)?,

                    NodeData::Document => panic!("Can't serialize Document node itself"),
                },

                SerializeOp::Close(name) => {
                    serializer.end_elem(name)?;
                }
            }
        }

        Ok(())
    }
}
