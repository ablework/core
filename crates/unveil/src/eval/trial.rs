use super::*;

impl<'a> Machine<'a> {
    // -- trial effects -----------------------------------------------------

    /// Starts recording the mutations a fold candidate performs.
    ///
    /// A function whose static purity is unknown can still be foldable for one
    /// call: its selected branch may be harmless even though other branches
    /// are not. The caller evaluates the call, then either accepts the trial
    /// with [`Machine::trial_allows`] and [`Machine::commit_trial`] or undoes
    /// it with [`Machine::rollback_trial`].
    pub fn begin_trial(&mut self) {
        self.trial = Some(Trial {
            root_bindings: self.scopes[0].vars.clone(),
            functions_len: self.functions.len(),
            arrays_len: self.arrays.len(),
            objects_len: self.objects.len(),
            bytes_len: self.bytes.len(),
            unknowns_len: self.unknowns.len(),
            ..Trial::default()
        });
    }

    /// Accepts a trial, keeping the state the evaluated call produced.
    pub fn commit_trial(&mut self) {
        self.trial = None;
    }

    /// Undoes every mutation recorded since [`Machine::begin_trial`].
    pub fn rollback_trial(&mut self) {
        let Some(trial) = self.trial.take() else {
            return;
        };
        for (name, value) in trial.bindings {
            self.scopes[0].vars.insert(name, value);
        }
        for (id, values) in trial.arrays {
            if let Some(slot) = self.arrays.get_mut(id) {
                *slot = values;
            }
        }
        for (id, properties) in trial.array_props {
            if let Some(slot) = self.array_props.get_mut(id) {
                *slot = properties;
            }
        }
        for (id, values) in trial.objects {
            if let Some(slot) = self.objects.get_mut(id) {
                *slot = values;
            }
        }
        for (id, getters) in trial.object_getters {
            if let Some(slot) = self.object_getters.get_mut(id) {
                *slot = getters;
            }
        }
        for (id, data) in trial.bytes {
            if let Some(slot) = self.bytes.get_mut(id) {
                *slot = data;
            }
        }
        for (id, properties) in trial.functions {
            if let Some(function) = self.functions.get_mut(id) {
                function.props = properties;
            }
        }
        self.unknowns.truncate(trial.unknowns_len);
    }

    /// True when every mutation a trial recorded is invisible outside the
    /// folded declaration.
    ///
    /// `private` names the root tables only this declaration references. Their
    /// writes disappear with the calls being folded. Fresh arrays and objects
    /// are owned by the evaluation, and a function allocated during the trial
    /// cannot be reached from the root environment unless the trial already
    /// recorded that store.
    pub fn trial_allows(&self, private: &BTreeSet<String>) -> bool {
        let Some(trial) = &self.trial else {
            return false;
        };
        let fold_debug = crate::calls::fold_debug_enabled();
        if fold_debug {
            tracing::debug!(
                "deobf: trial_allows bindings={:?} private={:?}",
                trial.bindings.keys().collect::<Vec<_>>(),
                private
            );
        }
        if trial.bindings.keys().any(|name| !private.contains(name)) {
            if fold_debug {
                tracing::debug!("deobf: trial_allows fail bindings");
            }
            return false;
        }
        for id in trial.arrays.keys().chain(trial.array_props.keys()) {
            if !self.trial_value_is_private(Value::Array(*id), private, trial) {
                if fold_debug {
                    tracing::debug!("deobf: trial_allows fail array id={id}");
                }
                return false;
            }
        }
        for id in trial.objects.keys().chain(trial.object_getters.keys()) {
            if !self.trial_value_is_private(Value::Object(*id), private, trial) {
                if fold_debug {
                    tracing::debug!("deobf: trial_allows fail object id={id}");
                }
                return false;
            }
        }
        for id in trial.bytes.keys() {
            if !self.trial_value_is_private(Value::Bytes(*id), private, trial) {
                return false;
            }
        }
        for id in trial.functions.keys() {
            if *id < trial.functions_len
                && !self.trial_value_is_private(Value::Function(*id), private, trial)
            {
                if fold_debug {
                    tracing::debug!("deobf: trial_allows fail function id={id}");
                }
                return false;
            }
        }
        true
    }

    pub(crate) fn trial_value_is_private(
        &self,
        value: Value,
        private: &BTreeSet<String>,
        trial: &Trial,
    ) -> bool {
        let fold_debug = crate::calls::fold_debug_enabled();
        match value {
            Value::Array(id) if id >= trial.arrays_len => return true,
            Value::Object(id) if id >= trial.objects_len => return true,
            Value::Bytes(id) if id >= trial.bytes_len => return true,
            Value::Function(id) if id >= trial.functions_len => return true,
            _ => {}
        }
        // A write is private when every root binding that held the value when
        // the trial began belongs to the folded declaration. An alias from a
        // non-private binding would still observe the mutation.
        let mut holders = 0;
        for (name, baseline) in &trial.root_bindings {
            if *baseline == value {
                holders += 1;
                if !private.contains(name) {
                    if fold_debug {
                        tracing::debug!(
                            "deobf: trial_value_is_private non-private holder name={name} value={value:?}"
                        );
                    }
                    return false;
                }
            }
        }
        if fold_debug {
            tracing::debug!("deobf: trial_value_is_private holders={holders} value={value:?}");
        }
        // A value no root binding held when the trial began is unreachable
        // from observable state: mutating it cannot be seen, so it is private
        // regardless of which declaration performed the write.
        true
    }

    /// Records an array's contents before the first trial mutation.
    pub(crate) fn snapshot_array(&mut self, id: usize) {
        let Some(trial) = self.trial.as_mut() else {
            return;
        };
        if trial.arrays.contains_key(&id) {
            return;
        }
        if let Some(values) = self.arrays.get(id) {
            let values = values.clone();
            trial.arrays.insert(id, values);
        }
    }

    pub(crate) fn snapshot_array_props(&mut self, id: usize) {
        let Some(trial) = self.trial.as_mut() else {
            return;
        };
        if trial.array_props.contains_key(&id) {
            return;
        }
        if let Some(properties) = self.array_props.get(id) {
            let properties = properties.clone();
            trial.array_props.insert(id, properties);
        }
    }

    pub(crate) fn snapshot_object(&mut self, id: usize) {
        let Some(trial) = self.trial.as_mut() else {
            return;
        };
        if !trial.objects.contains_key(&id)
            && let Some(values) = self.objects.get(id)
        {
            let values = values.clone();
            trial.objects.insert(id, values);
        }
        if !trial.object_getters.contains_key(&id)
            && let Some(getters) = self.object_getters.get(id)
        {
            let getters = getters.clone();
            trial.object_getters.insert(id, getters);
        }
    }

    pub(crate) fn snapshot_bytes(&mut self, id: usize) {
        let Some(trial) = self.trial.as_mut() else {
            return;
        };
        if trial.bytes.contains_key(&id) {
            return;
        }
        if let Some(data) = self.bytes.get(id) {
            let data = data.clone();
            trial.bytes.insert(id, data);
        }
    }

    pub(crate) fn snapshot_function(&mut self, id: usize) {
        let Some(trial) = self.trial.as_mut() else {
            return;
        };
        if trial.functions.contains_key(&id) {
            return;
        }
        if let Some(function) = self.functions.get(id) {
            let properties = function.props.clone();
            trial.functions.insert(id, properties);
        }
    }
}
