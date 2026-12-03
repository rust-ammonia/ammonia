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
//! a new ref and then a node will outlive the document. Nodes own their children, but only have
//! weak references to their parents.
//!
//! [tree structure]: https://en.wikipedia.org/wiki/Tree_(data_structure)
//! [dom wiki]: https://en.wikipedia.org/wiki/Document_Object_Model

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{HashSet, VecDeque};
use std::default::Default;
use std::fmt;
use std::io;
use std::mem;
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

#[derive(Default)]
struct ParseLinks {
    first_child: Cell<Option<Handle>>,
    last_child: Cell<Option<Handle>>,
    previous_sibling: Cell<Option<WeakHandle>>,
    next_sibling: Cell<Option<Handle>>,
}

/// A DOM node.
pub struct Node {
    /// Parent node.
    pub parent: Cell<Option<WeakHandle>>,
    /// Ordered child nodes, populated when the tree builder finishes.
    pub children: RefCell<Vec<Handle>>,
    // The tree builder can splice children in constant time. Finish transfers
    // them to the ordered vectors used by cleaning and serialization.
    parse_links: ParseLinks,
    /// Represents this node's data.
    pub data: NodeData,
}

impl Node {
    /// Create a new node from its contents
    pub fn new(data: NodeData) -> Rc<Self> {
        Rc::new(Node {
            data,
            parent: Cell::new(None),
            children: RefCell::new(Vec::new()),
            parse_links: ParseLinks::default(),
        })
    }

    fn parent(&self) -> Option<Handle> {
        let parent = self.parent.take()?;
        let handle = parent.upgrade().expect("dangling parent link");
        self.parent.set(Some(parent));
        Some(handle)
    }

    fn previous_sibling(&self) -> Option<Handle> {
        #[cfg(test)]
        record_sibling_read();
        let previous = self.parse_links.previous_sibling.take()?;
        let handle = previous.upgrade().expect("dangling sibling link");
        self.parse_links.previous_sibling.set(Some(previous));
        Some(handle)
    }

    fn take_first_child(&self) -> Option<Handle> {
        let first = self.parse_links.first_child.take()?;
        self.parse_links.last_child.set(None);
        Some(first)
    }

    fn take_next_sibling(&self) -> Option<Handle> {
        self.parse_links.previous_sibling.set(None);
        self.parse_links.next_sibling.take()
    }

    fn drain_parse_children(&self, children: &mut Vec<Handle>) {
        let mut child = self.take_first_child();
        while let Some(node) = child {
            child = node.take_next_sibling();
            children.push(node);
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let mut nodes = mem::take(self.children.get_mut());
        self.drain_parse_children(&mut nodes);
        while let Some(node) = nodes.pop() {
            nodes.extend(mem::take(&mut *node.children.borrow_mut()));
            node.drain_parse_children(&mut nodes);
            if let NodeData::Element {
                ref template_contents,
                ..
            } = node.data
            {
                nodes.extend(template_contents.borrow_mut().take());
            }
        }
    }
}

impl fmt::Debug for Node {
    fn fmt(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
        fmt.debug_struct("Node")
            .field("data", &self.data)
            .field("children", &self.children)
            .finish()
    }
}

/// Reference to a DOM node.
pub type Handle = Rc<Node>;

/// Weak reference to a DOM node, used for parent and previous-sibling links.
pub type WeakHandle = Weak<Node>;

/// Append a detached child to a finished DOM.
pub(crate) fn append_cleaned_child(new_parent: &Handle, child: Handle) {
    let previous_parent = child.parent.replace(Some(Rc::downgrade(new_parent)));
    // Invariant: child cannot have existing parent
    assert!(previous_parent.is_none());
    new_parent.children.borrow_mut().push(child);
}

#[cfg(test)]
thread_local! {
    static SIBLING_READS: Cell<usize> = const { Cell::new(0) };
}

#[cfg(test)]
fn record_sibling_read() {
    SIBLING_READS.set(SIBLING_READS.get() + 1);
}

fn append_parse_child(parent: &Handle, child: Handle) {
    let previous_parent = child.parent.replace(Some(Rc::downgrade(parent)));
    assert!(previous_parent.is_none());

    if let Some(previous) = parent.parse_links.last_child.replace(Some(child.clone())) {
        child
            .parse_links
            .previous_sibling
            .set(Some(Rc::downgrade(&previous)));
        previous.parse_links.next_sibling.set(Some(child));
    } else {
        parent.parse_links.first_child.set(Some(child));
    }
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
    let Some(parent) = target.parent.take() else {
        return;
    };
    let parent = parent.upgrade().expect("dangling parent link");
    let previous = target
        .parse_links
        .previous_sibling
        .take()
        .map(|previous| previous.upgrade().expect("dangling sibling link"));
    let next = target.parse_links.next_sibling.take();

    if let Some(previous) = &previous {
        previous.parse_links.next_sibling.set(next.clone());
    } else {
        parent.parse_links.first_child.set(next.clone());
    }
    if let Some(next) = next {
        next.parse_links
            .previous_sibling
            .set(previous.as_ref().map(Rc::downgrade));
    } else {
        parent.parse_links.last_child.set(previous);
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

/// The tree sink that builds an [`RcDom`].
///
/// While parsing, children are held in sibling links, and [`Node::children`]
/// stays empty. [`TreeSink::finish`] moves them into `children` and returns
/// the finished [`RcDom`].
#[derive(Default)]
pub struct RcDomSink(RcDom);

impl TreeSink for RcDomSink {
    type Output = RcDom;
    fn finish(self) -> RcDom {
        let mut pending = vec![self.0.document.clone()];
        while let Some(node) = pending.pop() {
            let mut children = node.children.borrow_mut();
            node.drain_parse_children(&mut children);
            pending.extend(
                children
                    .iter()
                    .filter(|child| matches!(child.data, NodeData::Element { .. }))
                    .cloned(),
            );
            if let NodeData::Element {
                ref template_contents,
                ..
            } = node.data
            {
                pending.extend(template_contents.borrow().iter().cloned());
            }
        }
        self.0
    }

    type Handle = Handle;

    type ElemName<'a> = ExpandedName<'a>;

    fn parse_error(&self, msg: Cow<'static, str>) {
        self.0.errors.borrow_mut().push(msg);
    }

    fn get_document(&self) -> Handle {
        self.0.document.clone()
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
        self.0.quirks_mode.set(mode);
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
            let last_child = parent.parse_links.last_child.take();
            let merged = last_child
                .as_ref()
                .is_some_and(|last| append_to_existing_text(last, text));
            parent.parse_links.last_child.set(last_child);
            if merged {
                return;
            }
        }

        append_parse_child(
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
        let parent = sibling
            .parent()
            .expect("append_before_sibling called on node without parent");
        if let NodeOrText::AppendNode(node) = &child {
            remove_from_parent(node);
        }
        let previous = sibling.previous_sibling();
        let child = match child {
            NodeOrText::AppendText(text) => {
                if let Some(previous) = &previous {
                    if append_to_existing_text(previous, &text) {
                        return;
                    }
                }
                Node::new(NodeData::Text {
                    contents: RefCell::new(text),
                })
            }
            NodeOrText::AppendNode(node) => node,
        };

        child.parent.set(Some(Rc::downgrade(&parent)));
        child
            .parse_links
            .previous_sibling
            .set(previous.as_ref().map(Rc::downgrade));
        child.parse_links.next_sibling.set(Some(sibling.clone()));
        sibling
            .parse_links
            .previous_sibling
            .set(Some(Rc::downgrade(&child)));

        if let Some(previous) = previous {
            previous.parse_links.next_sibling.set(Some(child));
        } else {
            parent.parse_links.first_child.set(Some(child));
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
        append_parse_child(&self.0.document, Node::new(NodeData::Doctype { name }));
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
        let mut next = node.take_first_child();
        while let Some(child) = next {
            next = child.take_next_sibling();
            child.parent.set(None);
            append_parse_child(new_parent, child);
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
            ChildrenOnly(_) => ops.extend(
                self.0
                    .children
                    .borrow()
                    .iter()
                    .map(|h| SerializeOp::Open(h.clone())),
            ),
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

                        ops.reserve(1 + handle.children.borrow().len());
                        ops.push_front(SerializeOp::Close(name.clone()));

                        for child in handle.children.borrow().iter().rev() {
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

#[cfg(test)]
mod tests {
    use super::{Handle, NodeData, RcDomSink, SIBLING_READS};
    use crate::Builder;
    use html5ever::tree_builder::{create_element, NodeOrText::AppendNode, TreeSink};
    use html5ever::{ns, LocalName, QualName};
    use std::io;
    use std::rc::Rc;

    fn element(sink: &RcDomSink, name: &str) -> Handle {
        create_element(
            sink,
            QualName::new(None, ns!(html), LocalName::from(name)),
            vec![],
        )
    }

    fn child_names(parent: &Handle) -> Vec<String> {
        parent
            .children
            .borrow()
            .iter()
            .map(|child| match &child.data {
                NodeData::Element { name, .. } => name.local.to_string(),
                other => panic!("unexpected child {other:?}"),
            })
            .collect()
    }

    #[test]
    fn misnested_formatting_keeps_reparented_children() {
        // The adoption agency algorithm detaches <p> from <b> and moves the
        // text of <p> into a new <b>.
        let document = Builder::new().clean("<b><p>x</b>y");
        assert_eq!(document.to_string(), "<b></b><p><b>x</b>y</p>");
    }

    #[test]
    fn removing_a_child_relinks_its_siblings() {
        let sink = RcDomSink::default();
        let parent = element(&sink, "div");
        sink.append(&sink.get_document(), AppendNode(parent.clone()));
        let [a, b, c, d, e] = ["a", "b", "code", "dd", "em"].map(|name| element(&sink, name));
        for child in [&a, &b, &c] {
            sink.append(&parent, AppendNode(child.clone()));
        }

        // Removing the last child moves the append position back.
        sink.remove_from_parent(&c);
        sink.append(&parent, AppendNode(d.clone()));
        // Removing a middle child joins its neighbours.
        sink.remove_from_parent(&b);
        sink.append_before_sibling(&d, AppendNode(e.clone()));
        // Inserting an attached node moves it.
        sink.append_before_sibling(&a, AppendNode(d.clone()));

        // Dropping the document would empty its descendants.
        let _dom = sink.finish();
        assert_eq!(child_names(&parent), ["dd", "a", "em"]);
        assert!(c.parent.take().is_none());
        assert!(b.parent.take().is_none());
    }

    #[test]
    fn reparenting_appends_children_in_order() {
        let sink = RcDomSink::default();
        let [from, to] = ["div", "p"].map(|name| element(&sink, name));
        let document = sink.get_document();
        sink.append(&document, AppendNode(from.clone()));
        sink.append(&document, AppendNode(to.clone()));
        sink.append(&to, AppendNode(element(&sink, "a")));
        for name in ["b", "code"] {
            sink.append(&from, AppendNode(element(&sink, name)));
        }

        sink.reparent_children(&from, &to);
        sink.append(&from, AppendNode(element(&sink, "em")));

        let _dom = sink.finish();
        assert_eq!(child_names(&to), ["a", "b", "code"]);
        assert_eq!(child_names(&from), ["em"]);
        for child in to.children.borrow().iter() {
            let parent = child.parent().expect("reparented child has a parent");
            assert!(Rc::ptr_eq(&parent, &to));
        }
    }

    #[test]
    fn finish_orders_template_contents() {
        let sink = RcDomSink::default();
        let template = element(&sink, "template");
        sink.append(&sink.get_document(), AppendNode(template.clone()));
        let contents = sink.get_template_contents(&template);
        for name in ["a", "b"] {
            sink.append(&contents, AppendNode(element(&sink, name)));
        }

        let _dom = sink.finish();
        assert_eq!(child_names(&contents), ["a", "b"]);
    }

    #[test]
    fn failed_read_frees_fostered_siblings_iteratively() {
        struct FailsAtEnd<'a>(&'a [u8]);
        impl io::Read for FailsAtEnd<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                if self.0.is_empty() {
                    return Err(io::Error::other("read failed"));
                }
                let count = self.0.read(buffer)?;
                Ok(count)
            }
        }

        // Enough siblings to overflow the stack if they were freed recursively.
        let source = format!("<table>{}", "<span>x</span>".repeat(100_000));
        let result = Builder::new().clean_from_reader(FailsAtEnd(source.as_bytes()));
        assert!(result.is_err());
    }

    #[test]
    fn foster_parenting_reads_at_most_one_sibling_per_element() {
        let elements = 256;
        let spans: String = (0..elements)
            .map(|index| format!("<span>{index}</span>"))
            .collect();
        let source = format!("<h1>Heading</h1><table>{spans}<tr><td>Cell</td></tr></table>");

        SIBLING_READS.set(0);
        let document = Builder::new().clean(&source);
        let reads = SIBLING_READS.get();

        assert!(
            reads <= elements,
            "fostering {elements} elements inspected {reads} siblings"
        );
        assert_eq!(
            document.to_string(),
            format!("<h1>Heading</h1>{spans}<table><tbody><tr><td>Cell</td></tr></tbody></table>")
        );
    }
}
