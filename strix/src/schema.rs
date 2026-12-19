//! Construct Pydantic classes with concrete annotations. The SDK and the
//! settings loader inspect model_fields, including aliases and validators.
use pyo3::{
    prelude::*,
    types::{PyDict, PyTuple},
};

pub type Obj<'p> = Bound<'p, PyAny>;
pub type Module<'p> = Bound<'p, PyModule>;

macro_rules! kwargs {
    ($py:expr, $($key:literal => $value:expr),* $(,)?) => {{
        let dict = pyo3::types::PyDict::new($py);
        $(dict.set_item($key,$value)?;)*
        dict
    }}
}

pub struct Schema<'p> {
    pub module: Module<'p>,
    pub typing: Module<'p>,
    pub pydantic: Module<'p>,
    pub builtins: Module<'p>,
    base: Obj<'p>,
    config: Bound<'p, PyDict>,
}
impl<'p> Schema<'p> {
    pub fn new(module: &Module<'p>, base: Obj<'p>, config: Bound<'p, PyDict>) -> PyResult<Self> {
        let py = module.py();
        Ok(Self {
            module: module.clone(),
            base,
            config,
            typing: py.import("typing")?,
            pydantic: py.import("pydantic")?,
            builtins: py.import("builtins")?,
        })
    }
    pub fn literal(&self, values: &[&str]) -> PyResult<Obj<'p>> {
        self.typing
            .getattr("Literal")?
            .get_item(PyTuple::new(self.module.py(), values)?)
    }
    pub fn optional(&self, ty: &Obj<'p>) -> PyResult<Obj<'p>> {
        self.typing.getattr("Optional")?.get_item(ty)
    }
    pub fn model(&self, name: &str) -> PyResult<Model<'_, 'p>> {
        let py = self.module.py();
        let annotations = PyDict::new(py);
        let attrs = kwargs!(py,
            "__module__"=>self.module.name()?,
            "__qualname__"=>name,
            "__annotations__"=>&annotations,
            "model_config"=>&self.config,
        );
        Ok(Model {
            schema: self,
            name: name.to_string(),
            attrs,
            annotations,
        })
    }
}

pub struct Model<'a, 'p> {
    schema: &'a Schema<'p>,
    name: String,
    pub attrs: Bound<'p, PyDict>,
    annotations: Bound<'p, PyDict>,
}
impl<'p> Model<'_, 'p> {
    pub fn field(&self, name: &str, ty: &Obj<'p>, opts: &Bound<'p, PyDict>) -> PyResult<()> {
        self.annotations.set_item(name, ty)?;
        self.attrs.set_item(
            name,
            self.schema.pydantic.call_method("Field", (), Some(opts))?,
        )
    }
    pub fn finish(self) -> PyResult<()> {
        let class = self
            .schema
            .builtins
            .call_method1("type", (&self.name, (&self.schema.base,), self.attrs))?;
        self.schema.module.add(self.name.as_str(), class)
    }
}
